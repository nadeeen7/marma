import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Download, ExternalLink, FileText, GitCompareArrows } from 'lucide-react'
import { useMemo, useState, type FormEvent } from 'react'
import { Link } from 'react-router-dom'

import { CopyableId } from '@/components/CopyableId'
import { DataTable, type DataTableColumn } from '@/components/DataTable'
import { EmptyState } from '@/components/EmptyState'
import { TableSkeleton } from '@/components/Skeleton'
import { useToast } from '@/components/ToastProvider'
import { Button } from '@/components/ui/button'
import { api, type ReportFormat, type ReportRead } from '@/lib/api'

const FORMATS: Array<{ value: ReportFormat; label: string; hint: string }> = [
  { value: 'html', label: 'HTML Report', hint: 'Executive summary, chart, evidence, appendix' },
  { value: 'pdf', label: 'PDF Report', hint: 'Printable A4 VAPT assessment report' },
  { value: 'json', label: 'JSON Export', hint: 'Structured report data for tooling' },
  { value: 'sarif', label: 'SARIF 2.1.0', hint: 'CI/CD security integration format' },
]

export function ReportsPage() {
  const queryClient = useQueryClient()
  const { pushToast } = useToast()

  const [scanId, setScanId] = useState('')
  const [format, setFormat] = useState<ReportFormat>('html')
  const [redact, setRedact] = useState(true)
  const [includeCompliance, setIncludeCompliance] = useState(false)
  const [lastReport, setLastReport] = useState<ReportRead | null>(null)

  const scansQuery = useQuery({
    queryKey: ['scans'],
    queryFn: () => api.listScans(),
  })

  const targetsQuery = useQuery({
    queryKey: ['targets'],
    queryFn: () => api.listTargets(),
  })

  const reportsQuery = useQuery({
    queryKey: ['reports'],
    queryFn: () => api.listReports(),
  })

  const activeScanId = scanId || scansQuery.data?.[0]?.id || ''

  const targetNames = useMemo(() => {
    const map = new Map<string, string>()
    for (const t of targetsQuery.data ?? []) {
      map.set(t.id, t.name)
    }
    return map
  }, [targetsQuery.data])

  const generateMutation = useMutation({
    mutationFn: () =>
      api.generateReport({
        scan_id: activeScanId,
        format,
        redact,
        include_compliance: includeCompliance,
      }),
    onSuccess: (created) => {
      setLastReport(created)
      void queryClient.invalidateQueries({ queryKey: ['reports'] })
      pushToast({
        title: `Generated ${created.format.toUpperCase()} report`,
        variant: 'success',
      })
    },
  })

  const columns: DataTableColumn<ReportRead>[] = useMemo(
    () => [
      {
        id: 'format',
        header: 'Format',
        accessor: (r) => r.format,
        cell: (r) => (
          <span className="rounded border border-border bg-transparent px-2 py-0.5 font-mono text-[11px] text-muted-foreground uppercase">
            {r.format}
          </span>
        ),
        sortable: true,
      },
      {
        id: 'scan_id',
        header: 'Scan ID',
        accessor: (r) => r.scan_id,
        cell: (r) => (
          <div className="flex items-center gap-1.5">
            <Link
              to={`/scans/${r.scan_id}`}
              className="font-mono text-xs text-foreground hover:text-primary hover:underline"
            >
              {r.scan_id.slice(0, 8)}&hellip;
            </Link>
            <CopyableId id={r.scan_id} className="[&>span]:hidden" />
          </div>
        ),
        sortable: true,
      },
      {
        id: 'created_at',
        header: 'Generated',
        accessor: (r) => r.created_at,
        cell: (r) => (
          <span className="text-xs text-muted-foreground">
            {new Date(r.created_at).toLocaleString()}
          </span>
        ),
        sortable: true,
      },
      {
        id: 'actions',
        header: '',
        accessor: () => '',
        cell: (r) => (
          <div className="flex justify-end gap-2">
            {r.format === 'html' && (
              <a
                href={api.reportDownloadUrl(r.id, true)}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1 rounded-md border border-border px-2.5 py-1 text-xs hover:bg-muted"
              >
                <ExternalLink className="size-3.5" />
                <span>Open</span>
              </a>
            )}
            <a
              href={api.reportDownloadUrl(r.id, false)}
              className="inline-flex items-center gap-1 rounded-md border border-border px-2.5 py-1 text-xs hover:bg-muted"
            >
              <Download className="size-3.5" />
              <span>Download</span>
            </a>
          </div>
        ),
      },
    ],
    [],
  )

  const handleGenerate = (event: FormEvent) => {
    event.preventDefault()
    if (!activeScanId) return
    generateMutation.mutate()
  }

  return (
    <div className="mx-auto max-w-6xl space-y-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[28px] leading-tight font-bold tracking-tight">Reports</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Export assessment reports as HTML, PDF, JSON, or SARIF 2.1.0.
          </p>
        </div>

        <Link to="/scans/compare">
          <Button variant="outline" size="sm">
            <GitCompareArrows className="size-4" strokeWidth={1.75} />
            <span>Compare Scans</span>
          </Button>
        </Link>
      </div>

      <form
        onSubmit={handleGenerate}
        className="space-y-4 rounded-[10px] border border-border bg-card p-6 shadow-card"
      >
        <h2 className="text-base font-semibold tracking-tight">Generate Report</h2>

        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label
              htmlFor="rep-scan-select"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Scan
            </label>
            <select
              id="rep-scan-select"
              value={activeScanId}
              onChange={(e) => setScanId(e.target.value)}
              className="h-9 w-full rounded-lg border border-input bg-background px-2.5 text-sm"
            >
              {(scansQuery.data ?? []).length === 0 && <option value="">No scans available</option>}
              {(scansQuery.data ?? []).map((s) => (
                <option key={s.id} value={s.id}>
                  {targetNames.get(s.target_id) ?? s.target_id} &mdash; {s.status} (
                  {new Date(s.created_at).toLocaleString()})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="rep-format-select"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Format
            </label>
            <select
              id="rep-format-select"
              value={format}
              onChange={(e) => setFormat(e.target.value as ReportFormat)}
              className="h-9 w-full rounded-lg border border-input bg-background px-2.5 text-sm"
            >
              {FORMATS.map((f) => (
                <option key={f.value} value={f.value}>
                  {f.label}
                </option>
              ))}
            </select>
            <p className="mt-1 text-xs text-muted-foreground">
              {FORMATS.find((f) => f.value === format)?.hint}
            </p>
          </div>
        </div>

        <label className="flex cursor-pointer items-center gap-2.5 text-sm">
          <input
            type="checkbox"
            checked={redact}
            onChange={(e) => setRedact(e.target.checked)}
            className="size-4 rounded border-input accent-primary"
          />
          <span>
            Aggressive export redaction (mask tokens, JWTs, emails, SSNs, and card patterns in
            exported evidence)
          </span>
        </label>

        <label className="flex cursor-pointer items-center gap-2.5 text-sm">
          <input
            type="checkbox"
            checked={includeCompliance}
            onChange={(e) => setIncludeCompliance(e.target.checked)}
            className="size-4 rounded border-input accent-primary"
          />
          <span>
            Include Compliance Relevance appendix (GDPR, PCI-DSS, OWASP ASVS — guidance only, not
            legal or compliance advice)
          </span>
        </label>

        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" disabled={!activeScanId || generateMutation.isPending}>
            <FileText className="size-4" strokeWidth={1.75} />
            <span>{generateMutation.isPending ? 'Generating...' : 'Generate report'}</span>
          </Button>

          {lastReport && (
            <div className="flex items-center gap-2">
              {lastReport.format === 'html' && (
                <a
                  href={api.reportDownloadUrl(lastReport.id, true)}
                  target="_blank"
                  rel="noreferrer"
                >
                  <Button type="button" variant="outline" size="sm">
                    <ExternalLink className="size-4" />
                    <span>Open HTML in new tab</span>
                  </Button>
                </a>
              )}
              <a href={api.reportDownloadUrl(lastReport.id, false)}>
                <Button type="button" variant="outline" size="sm">
                  <Download className="size-4" />
                  <span>Download {lastReport.format.toUpperCase()}</span>
                </Button>
              </a>
            </div>
          )}
        </div>
      </form>

      <section className="space-y-3">
        <h2 className="text-base font-semibold tracking-tight">Generated Reports</h2>
        {reportsQuery.isPending && <TableSkeleton rows={3} />}
        {reportsQuery.isError && (
          <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
            Failed to load reports: {reportsQuery.error.message}
          </div>
        )}
        {reportsQuery.isSuccess && reportsQuery.data.length === 0 && (
          <EmptyState
            icon={FileText}
            title="No reports generated yet"
            description="Select a scan and format above to export your first report."
          />
        )}
        {reportsQuery.isSuccess && reportsQuery.data.length > 0 && (
          <DataTable
            data={reportsQuery.data}
            columns={columns}
            getRowKey={(r) => r.id}
            searchPlaceholder="Filter reports..."
          />
        )}
      </section>
    </div>
  )
}
