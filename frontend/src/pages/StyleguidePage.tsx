import { ShieldAlert } from 'lucide-react'
import { useState } from 'react'

import { ConfirmDialog } from '@/components/ConfirmDialog'
import { DataTable, type DataTableColumn } from '@/components/DataTable'
import { EmptyState } from '@/components/EmptyState'
import { HttpViewer } from '@/components/HttpViewer'
import { JsonViewer } from '@/components/JsonViewer'
import { SeverityBadge } from '@/components/SeverityBadge'
import { Skeleton, TableSkeleton } from '@/components/Skeleton'
import { StatusBadge, type AnyStatus } from '@/components/StatusBadge'
import { useToast } from '@/components/ToastProvider'
import { Button } from '@/components/ui/button'
import type { Severity } from '@/lib/api/types'

interface SampleFinding {
  id: string
  title: string
  endpoint: string
  severity: Severity
  status: AnyStatus
  owasp: string
  score: number
}

const SAMPLE_FINDINGS: SampleFinding[] = [
  {
    id: 'f-1',
    title: 'Broken Object Level Authorization on /items/{id}',
    endpoint: 'GET /items/{id}',
    severity: 'high',
    status: 'open',
    owasp: 'API1:2023',
    score: 8.1,
  },
  {
    id: 'f-2',
    title: '[Active] JWT alg=none unsigned token accepted',
    endpoint: 'GET /profile',
    severity: 'critical',
    status: 'open',
    owasp: 'API2:2023',
    score: 9.8,
  },
  {
    id: 'f-3',
    title: 'CORS reflects arbitrary origin without credentials',
    endpoint: 'GET /api/data',
    severity: 'medium',
    status: 'accepted',
    owasp: 'API8:2023',
    score: 5.4,
  },
  {
    id: 'f-4',
    title: 'Missing X-Content-Type-Options header',
    endpoint: 'GET /api/items',
    severity: 'low',
    status: 'fixed',
    owasp: 'API8:2023',
    score: 3.1,
  },
  {
    id: 'f-5',
    title: 'Demo: Server header exposed',
    endpoint: 'GET /',
    severity: 'info',
    status: 'false_positive',
    owasp: 'INFO:DEMO',
    score: 0.0,
  },
  {
    id: 'f-6',
    title: 'Rate limit bypassed via X-Forwarded-For',
    endpoint: 'POST /auth/login',
    severity: 'high',
    status: 'open',
    owasp: 'API4:2023',
    score: 7.5,
  },
]

const SAMPLE_COLUMNS: DataTableColumn<SampleFinding>[] = [
  {
    id: 'severity',
    header: 'Severity',
    accessor: (r) => r.severity,
    cell: (r) => <SeverityBadge severity={r.severity} />,
    sortable: true,
  },
  {
    id: 'title',
    header: 'Title',
    accessor: (r) => r.title,
    sortable: true,
  },
  {
    id: 'endpoint',
    header: 'Endpoint',
    accessor: (r) => r.endpoint,
    cell: (r) => <span className="font-mono text-xs">{r.endpoint}</span>,
    sortable: true,
  },
  {
    id: 'status',
    header: 'Status',
    accessor: (r) => r.status,
    cell: (r) => <StatusBadge status={r.status} />,
    sortable: true,
  },
  {
    id: 'score',
    header: 'CVSS',
    accessor: (r) => r.score,
    sortable: true,
  },
]

const SAMPLE_EVIDENCE = {
  request_method: 'GET',
  request_url: 'http://127.0.0.1:8080/items/101',
  request_headers: {
    Host: '127.0.0.1:8080',
    Authorization: '[REDACTED]',
    Accept: 'application/json',
  },
  request_body: null,
  response_status: 200,
  response_headers: {
    'Content-Type': 'application/json',
    'Cache-Control': 'no-store',
    'Set-Cookie': '[REDACTED]',
  },
  response_body: JSON.stringify({ id: 101, owner: 'alice', title: 'Private Invoice' }),
  response_time_ms: 42,
  note: 'Sample redacted evidence exchange matching backend EvidenceRead shape.',
}

const SAMPLE_JSON = {
  scan_id: 'a7b3f9d0-1234-4a5b-9c8d-000000000001',
  status: 'completed',
  totals: { passed: 3, finding: 2, skipped: 1, failed: 0 },
  auth: { header: 'Authorization', token: '[REDACTED]' },
  config: {
    include_intrusive: false,
    rate_limit_rps: 5,
    checks: ['bola', 'jwt_checks', 'cors', 'security_headers'],
  },
}

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
const ALL_STATUSES: AnyStatus[] = [
  'queued',
  'running',
  'completed',
  'cancelled',
  'passed',
  'finding',
  'skipped',
  'failed',
  'open',
  'fixed',
  'accepted',
  'false_positive',
]

export function StyleguidePage() {
  const { pushToast } = useToast()
  const [dialogOpen, setDialogOpen] = useState(false)

  return (
    <div className="mx-auto max-w-5xl space-y-10 pb-12">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Marma Component Styleguide</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Visual review of Phase 5 design tokens and reusable components. Toggle Light/Dark in the
          top bar to verify contrast in both themes.
        </p>
      </div>

      {/* Severity & Status Badges */}
      <section className="space-y-4 rounded-xl border border-border bg-card p-6">
        <h2 className="text-lg font-semibold">SeverityBadge &amp; StatusBadge</h2>
        <div>
          <p className="mb-2 text-xs font-medium tracking-wide text-muted-foreground uppercase">
            Severity tokens
          </p>
          <div className="flex flex-wrap gap-2">
            {SEVERITIES.map((sev) => (
              <SeverityBadge key={sev} severity={sev} />
            ))}
          </div>
        </div>

        <div>
          <p className="mb-2 text-xs font-medium tracking-wide text-muted-foreground uppercase">
            Status tokens
          </p>
          <div className="flex flex-wrap gap-2">
            {ALL_STATUSES.map((st) => (
              <StatusBadge key={st} status={st} />
            ))}
          </div>
        </div>
      </section>

      {/* HttpViewer */}
      <section className="space-y-3 rounded-xl border border-border bg-card p-6">
        <h2 className="text-lg font-semibold">HttpViewer</h2>
        <p className="text-sm text-muted-foreground">
          Syntax-highlighted request/response viewer with copy button and `[REDACTED]` badges.
        </p>
        <HttpViewer data={SAMPLE_EVIDENCE} />
      </section>

      {/* JsonViewer */}
      <section className="space-y-3 rounded-xl border border-border bg-card p-6">
        <h2 className="text-lg font-semibold">JsonViewer</h2>
        <p className="text-sm text-muted-foreground">Collapsible JSON tree for scan metadata.</p>
        <JsonViewer data={SAMPLE_JSON} defaultExpandedDepth={2} />
      </section>

      {/* DataTable */}
      <section className="space-y-3 rounded-xl border border-border bg-card p-6">
        <h2 className="text-lg font-semibold">DataTable</h2>
        <p className="text-sm text-muted-foreground">
          Generic sortable, filterable, paginated table (pageSize=4 here to demonstrate paging).
        </p>
        <DataTable
          data={SAMPLE_FINDINGS}
          columns={SAMPLE_COLUMNS}
          getRowKey={(row) => row.id}
          pageSize={4}
          searchPlaceholder="Filter sample findings..."
        />
      </section>

      {/* ConfirmDialog & Toast */}
      <section className="space-y-3 rounded-xl border border-border bg-card p-6">
        <h2 className="text-lg font-semibold">ConfirmDialog &amp; Toasts</h2>
        <div className="flex flex-wrap gap-2">
          <Button variant="destructive" onClick={() => setDialogOpen(true)}>
            Open destructive dialog
          </Button>
          <Button
            variant="outline"
            onClick={() =>
              pushToast({
                title: 'Request failed',
                description: 'Sample global API error toast.',
                variant: 'error',
              })
            }
          >
            Trigger error toast
          </Button>
          <Button
            variant="outline"
            onClick={() =>
              pushToast({
                title: 'Target authorized',
                description: 'Sample success toast notification.',
                variant: 'success',
              })
            }
          >
            Trigger success toast
          </Button>
        </div>

        <ConfirmDialog
          open={dialogOpen}
          title="Delete target and scan history?"
          description="This action cannot be undone. All scans, findings, and evidence belonging to this target will be permanently removed."
          confirmLabel="Delete target"
          destructive
          onCancel={() => setDialogOpen(false)}
          onConfirm={() => {
            setDialogOpen(false)
            pushToast({ title: 'Confirmed (demo only)', variant: 'success' })
          }}
        />
      </section>

      {/* Skeletons & EmptyState */}
      <section className="grid gap-6 md:grid-cols-2">
        <div className="space-y-3 rounded-xl border border-border bg-card p-6">
          <h2 className="text-lg font-semibold">Loading Skeletons</h2>
          <Skeleton className="h-5 w-1/2" />
          <TableSkeleton rows={3} />
        </div>
        <div className="space-y-3 rounded-xl border border-border bg-card p-6">
          <h2 className="text-lg font-semibold">EmptyState</h2>
          <EmptyState
            icon={ShieldAlert}
            title="No findings yet"
            description="Run an authorized scan against a target to populate security findings and evidence."
            action={<Button size="sm">New Scan</Button>}
          />
        </div>
      </section>
    </div>
  )
}
