import { ArrowRight, ShieldCheck } from 'lucide-react'
import { Link } from 'react-router-dom'
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'

import { EmptyState } from '@/components/EmptyState'
import { ScorecardBadge } from '@/components/ScorecardBadge'
import { SeverityBadge } from '@/components/SeverityBadge'
import { Skeleton } from '@/components/Skeleton'
import type { IntelligenceOverviewResponse } from '@/lib/api'
import { cn } from '@/lib/utils'

interface AssessmentIntelligenceSectionProps {
  title?: string
  data?: IntelligenceOverviewResponse
  isPending: boolean
  isError: boolean
  errorMessage?: string
  emptyTitle?: string
  emptyDescription?: string
}

const OWASP_STATUS_STYLE: Record<'vulnerable' | 'passed' | 'skipped', string> = {
  vulnerable: 'border-severity-high-border bg-severity-high-bg text-severity-high',
  passed: 'border-status-success-border bg-status-success-bg text-status-success',
  skipped: 'border-border bg-surface-elevated text-muted-foreground',
}

export function AssessmentIntelligenceSection({
  title = 'Assessment Intelligence',
  data,
  isPending,
  isError,
  errorMessage,
  emptyTitle = 'No completed assessment yet',
  emptyDescription = 'Run and complete a scan to populate security posture, OWASP coverage, CWEs, and endpoint risk.',
}: AssessmentIntelligenceSectionProps) {
  if (isPending) {
    return (
      <section className="space-y-4">
        <h2 className="text-base font-semibold tracking-[0.2px]">{title}</h2>
        <div className="grid gap-4 md:grid-cols-3">
          <Skeleton className="h-32 rounded-[10px]" />
          <Skeleton className="h-32 rounded-[10px]" />
          <Skeleton className="h-32 rounded-[10px]" />
        </div>
        <Skeleton className="h-48 rounded-[10px]" />
      </section>
    )
  }

  if (isError) {
    return (
      <section className="space-y-3">
        <h2 className="text-base font-semibold tracking-[0.2px]">{title}</h2>
        <div className="rounded-[10px] border border-status-danger-border bg-status-danger-bg p-5 text-sm text-status-danger">
          Failed to load assessment intelligence: {errorMessage ?? 'Unexpected error'}
        </div>
      </section>
    )
  }

  if (!data || !data.assessed) {
    return (
      <section className="space-y-4 rounded-[10px] border border-border bg-card p-6 shadow-card">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold tracking-[0.2px]">{title}</h2>
          <span className="rounded border border-border px-2 py-0.5 font-mono text-xs text-muted-foreground">
            Unassessed
          </span>
        </div>
        <EmptyState icon={ShieldCheck} title={emptyTitle} description={emptyDescription} />
      </section>
    )
  }

  const cweChartData = data.cwe_distribution.slice(0, 6).map((item) => ({
    name: item.cwe,
    open: item.open_count,
    total: item.count,
  }))

  return (
    <section className="space-y-6" aria-label={title}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-base font-semibold tracking-[0.2px]">{title}</h2>
          <p className="text-xs text-muted-foreground">
            Latest completed assessment per target across {data.assessed_targets} assessed target(s)
          </p>
        </div>
        {data.last_assessed_at && (
          <span className="font-mono text-xs text-muted-foreground">
            Last assessed: {new Date(data.last_assessed_at).toLocaleString()}
          </span>
        )}
      </div>

      {/* Row 1: Posture, Remediation Progress, Test Coverage */}
      <div className="grid gap-4 md:grid-cols-3">
        {/* A. Security Posture */}
        <div className="rounded-[10px] border border-border bg-card p-6 shadow-card">
          <p className="text-xs font-semibold tracking-wider text-muted-foreground uppercase">
            Security Posture
          </p>
          <div className="mt-3 flex items-center gap-4">
            <ScorecardBadge grade={data.grade} size="md" />
            <div>
              <p className="font-mono text-2xl font-bold tabular-nums">
                {data.score !== null ? `${data.score}/100` : 'N/A'}
              </p>
              <p
                className="text-xs text-muted-foreground capitalize"
                title="Deduplicated open findings from the latest completed assessment per target"
              >
                Scope: {data.scope} &middot; {data.open_findings} latest-assessment open
              </p>
            </div>
          </div>
        </div>

        {/* B. Remediation Progress */}
        <div className="rounded-[10px] border border-border bg-card p-6 shadow-card">
          <div className="flex items-center justify-between">
            <p className="text-xs font-semibold tracking-wider text-muted-foreground uppercase">
              Remediation Progress
            </p>
            <span className="font-mono text-xs font-semibold text-foreground tabular-nums">
              {data.remediation_progress.remediation_pct}% fixed
            </span>
          </div>
          <div
            className="mt-3 h-2 w-full overflow-hidden rounded-full bg-surface-recessed"
            role="progressbar"
            aria-label="Remediation percentage"
            aria-valuenow={data.remediation_progress.remediation_pct}
            aria-valuemin={0}
            aria-valuemax={100}
          >
            <div
              className="h-full bg-status-success transition-all"
              style={{ width: `${Math.min(100, data.remediation_progress.remediation_pct)}%` }}
            />
          </div>
          <div className="mt-3 grid grid-cols-4 gap-2 text-center font-mono text-xs">
            <div>
              <p className="font-semibold text-severity-high tabular-nums">
                {data.remediation_progress.open}
              </p>
              <p className="text-[11px] text-muted-foreground">Open</p>
            </div>
            <div>
              <p className="font-semibold text-status-success tabular-nums">
                {data.remediation_progress.fixed}
              </p>
              <p className="text-[11px] text-muted-foreground">Fixed</p>
            </div>
            <div>
              <p className="font-semibold text-foreground tabular-nums">
                {data.remediation_progress.accepted}
              </p>
              <p className="text-[11px] text-muted-foreground">Accepted</p>
            </div>
            <div>
              <p className="font-semibold text-muted-foreground tabular-nums">
                {data.remediation_progress.false_positive}
              </p>
              <p className="text-[11px] text-muted-foreground">FP</p>
            </div>
          </div>
        </div>

        {/* F. Test Coverage */}
        <div className="rounded-[10px] border border-border bg-card p-6 shadow-card">
          <p className="text-xs font-semibold tracking-wider text-muted-foreground uppercase">
            Check Coverage
          </p>
          <div className="mt-4 grid grid-cols-4 gap-2 text-center font-mono text-xs">
            <div>
              <p className="text-lg font-bold text-status-success tabular-nums">
                {data.check_coverage.passed}
              </p>
              <p className="text-[11px] text-muted-foreground">Passed</p>
            </div>
            <div>
              <p className="text-lg font-bold text-severity-high tabular-nums">
                {data.check_coverage.finding}
              </p>
              <p className="text-[11px] text-muted-foreground">Finding</p>
            </div>
            <div>
              <p className="text-lg font-bold text-muted-foreground tabular-nums">
                {data.check_coverage.skipped}
              </p>
              <p className="text-[11px] text-muted-foreground">Skipped</p>
            </div>
            <div>
              <p className="text-lg font-bold text-status-danger tabular-nums">
                {data.check_coverage.failed}
              </p>
              <p className="text-[11px] text-muted-foreground">Failed</p>
            </div>
          </div>
        </div>
      </div>

      {/* Row 2: C. OWASP API Top 10 Coverage */}
      <div className="space-y-4 rounded-[10px] border border-border bg-card p-6 shadow-card">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold">OWASP API Top 10 (2023) Coverage</h3>
          <span className="text-xs text-muted-foreground">
            Skipped categories are never counted as Passed
          </span>
        </div>
        <div className="grid gap-2.5 md:grid-cols-2">
          {data.owasp_coverage.map((row) => (
            <div
              key={row.category}
              className="flex items-center justify-between gap-3 rounded-lg border border-border bg-surface-recessed px-3.5 py-2.5"
            >
              <div className="min-w-0">
                <p className="font-mono text-xs font-semibold text-foreground">{row.category}</p>
                <p className="truncate text-xs text-muted-foreground">{row.name}</p>
              </div>
              <span
                className={cn(
                  'shrink-0 rounded border px-2 py-0.5 text-[11px] font-medium whitespace-nowrap',
                  OWASP_STATUS_STYLE[row.status],
                )}
              >
                {row.label}
                {row.open_findings > 0 ? ` (${row.open_findings})` : ''}
              </span>
            </div>
          ))}
        </div>
      </div>

      {/* Row 3: D. CWE Distribution & E. Highest-Risk Endpoints */}
      <div className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-4 rounded-[10px] border border-border bg-card p-6 shadow-card">
          <h3 className="text-sm font-semibold">CWE Distribution</h3>
          {cweChartData.length === 0 ? (
            <p className="text-xs text-muted-foreground">No CWE-mapped findings recorded.</p>
          ) : (
            <div className="h-52 w-full" aria-label="CWE distribution chart">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={cweChartData} layout="vertical" margin={{ left: 16, right: 16 }}>
                  <XAxis type="number" allowDecimals={false} tick={{ fontSize: 11 }} />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={78}
                    tick={{ fontSize: 11, fill: 'var(--text-muted)' }}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'var(--popover)',
                      borderColor: 'var(--border)',
                      borderRadius: '0.5rem',
                      color: 'var(--popover-foreground)',
                      fontSize: '0.75rem',
                    }}
                  />
                  <Bar
                    dataKey="open"
                    name="Open findings"
                    fill="var(--primary)"
                    radius={[0, 4, 4, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="space-y-4 rounded-[10px] border border-border bg-card p-6 shadow-card">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold">Highest-Risk Endpoints</h3>
            <Link
              to="/findings"
              className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
            >
              <span>View findings</span>
              <ArrowRight className="size-3.5" />
            </Link>
          </div>
          {data.endpoint_risk.length === 0 ? (
            <p className="text-xs text-muted-foreground">
              No endpoint-level open findings recorded.
            </p>
          ) : (
            <div className="space-y-2">
              {data.endpoint_risk.slice(0, 6).map((ep) => (
                <Link
                  key={ep.endpoint}
                  to="/findings"
                  className="flex items-center justify-between gap-3 rounded-lg border border-border bg-surface-recessed px-3.5 py-2.5 transition-colors hover:border-primary/40 hover:bg-surface-elevated"
                >
                  <span className="truncate font-mono text-xs text-foreground">{ep.endpoint}</span>
                  <div className="flex shrink-0 items-center gap-2">
                    {ep.highest_severity && <SeverityBadge severity={ep.highest_severity} />}
                    <span className="font-mono text-xs text-muted-foreground tabular-nums">
                      {ep.open_findings} open
                    </span>
                  </div>
                </Link>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  )
}
