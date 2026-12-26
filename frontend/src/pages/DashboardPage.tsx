import { useQueries, useQuery } from '@tanstack/react-query'
import {
  Activity,
  ArrowRight,
  Award,
  Crosshair,
  FolderKanban,
  Plus,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react'
import { useMemo } from 'react'
import { Link } from 'react-router-dom'
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts'

import logoWordmark from '@/assets/logo-marma-wordmark.jpg'
import { AssessmentIntelligenceSection } from '@/components/AssessmentIntelligenceSection'
import { CopyableId } from '@/components/CopyableId'
import { EmptyState } from '@/components/EmptyState'
import { ScorecardBadge } from '@/components/ScorecardBadge'
import { CardSkeleton, Skeleton } from '@/components/Skeleton'
import { StatusBadge } from '@/components/StatusBadge'
import { Button } from '@/components/ui/button'
import { api, type Severity } from '@/lib/api'
import { cn } from '@/lib/utils'

const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'info']

const SEVERITY_COLORS: Record<Severity, string> = {
  critical: 'var(--severity-critical)',
  high: 'var(--severity-high)',
  medium: 'var(--severity-medium)',
  low: 'var(--severity-low)',
  info: 'var(--severity-info)',
}

export function DashboardPage() {
  const healthQuery = useQuery({
    queryKey: ['health-details'],
    queryFn: api.healthDetails,
  })
  const projectsQuery = useQuery({
    queryKey: ['projects'],
    queryFn: api.listProjects,
  })
  const targetsQuery = useQuery({
    queryKey: ['targets'],
    queryFn: () => api.listTargets(),
  })
  const scansQuery = useQuery({
    queryKey: ['scans'],
    queryFn: () => api.listScans(),
  })
  const openFindingsQuery = useQuery({
    queryKey: ['findings', 'dashboard-open'],
    queryFn: () => api.listFindings({ status: 'open', limit: 500 }),
  })
  const intelligenceQuery = useQuery({
    queryKey: ['intelligence', 'overview'],
    queryFn: () => api.getIntelligenceOverview(),
  })

  const projects = projectsQuery.data ?? []
  const targets = useMemo(() => targetsQuery.data ?? [], [targetsQuery.data])
  const scans = useMemo(() => scansQuery.data ?? [], [scansQuery.data])
  const openFindings = useMemo(() => openFindingsQuery.data ?? [], [openFindingsQuery.data])

  const authorizedTargetsCount = useMemo(
    () => targets.filter((t) => t.authorized_confirmed).length,
    [targets],
  )

  const scanStats = useMemo(() => {
    const completed = scans.filter((s) => s.status === 'completed').length
    const running = scans.filter((s) => s.status === 'running' || s.status === 'queued').length
    return { completed, running }
  }, [scans])

  const severityCounts = useMemo(() => {
    const counts: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    }
    for (const finding of openFindings) {
      counts[finding.severity] += 1
    }
    return counts
  }, [openFindings])

  const chartData = useMemo(
    () =>
      SEVERITIES.map((sev) => ({
        name: sev.charAt(0).toUpperCase() + sev.slice(1),
        severity: sev,
        value: severityCounts[sev],
        color: SEVERITY_COLORS[sev],
      })).filter((item) => item.value > 0),
    [severityCounts],
  )

  const targetNameById = useMemo(() => {
    const map = new Map<string, string>()
    for (const target of targets) {
      map.set(target.id, target.name)
    }
    return map
  }, [targets])

  const recentScans = useMemo(
    () =>
      [...scans]
        .sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime())
        .slice(0, 5),
    [scans],
  )

  const targetsWithCompletedScans = useMemo(() => {
    const completedTargetIds = new Set(
      scans.filter((s) => s.status === 'completed').map((s) => s.target_id),
    )
    return targets.filter((t) => completedTargetIds.has(t.id))
  }, [scans, targets])

  const scorecardQueries = useQueries({
    queries: targetsWithCompletedScans.map((target) => ({
      queryKey: ['target-scorecard', target.id],
      queryFn: () => api.getTargetScorecard(target.id),
      retry: false,
    })),
  })

  const scanDateById = useMemo(() => {
    const map = new Map<string, string>()
    for (const s of scans) {
      map.set(s.id, s.finished_at ?? s.created_at)
    }
    return map
  }, [scans])

  const isKpiLoading =
    projectsQuery.isPending ||
    targetsQuery.isPending ||
    scansQuery.isPending ||
    openFindingsQuery.isPending

  const hasCritical = severityCounts.critical > 0
  const hasHigh = severityCounts.high > 0

  return (
    <div className="mx-auto max-w-6xl space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-[10px] border border-border bg-card p-6 shadow-card">
        <div className="flex items-center gap-4">
          <img
            src={logoWordmark}
            alt="MARMA — Beyond Every Endpoint"
            className="size-14 shrink-0 rounded-lg border border-border/70 object-contain"
          />
          <div>
            <h1 className="text-[28px] leading-tight font-bold tracking-tight">
              Security Overview
            </h1>
            <p className="mt-1 text-sm text-muted-foreground">
              Posture across authorized API targets, scans, and open findings.
            </p>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Link to="/targets">
            <Button variant="outline">
              <Crosshair strokeWidth={1.75} />
              <span>Manage Targets</span>
            </Button>
          </Link>
          <Link to="/scans/new">
            <Button>
              <Plus strokeWidth={1.75} />
              <span>New Scan</span>
            </Button>
          </Link>
        </div>
      </div>

      {/* KPI Stat Cards */}
      {isKpiLoading ? (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <CardSkeleton />
          <CardSkeleton />
          <CardSkeleton />
          <CardSkeleton />
        </div>
      ) : (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Link
            to="/targets"
            className="group flex flex-col justify-between rounded-[10px] border border-border bg-card p-6 shadow-card transition-all duration-150 hover:bg-surface-elevated hover:shadow-card-hover"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium tracking-wider text-muted-foreground uppercase">
                Projects
              </span>
              <FolderKanban className="size-[22px] text-muted-foreground" strokeWidth={1.75} />
            </div>
            <p className="mt-3 font-mono text-3xl font-bold tracking-tight tabular-nums">
              {projects.length}
            </p>
            <p className="mt-1 text-xs text-muted-foreground">Active workspace groupings</p>
          </Link>

          <Link
            to="/targets"
            className="group flex flex-col justify-between rounded-[10px] border border-border bg-card p-6 shadow-card transition-all duration-150 hover:bg-surface-elevated hover:shadow-card-hover"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium tracking-wider text-muted-foreground uppercase">
                Targets
              </span>
              <Crosshair className="size-[22px] text-primary" strokeWidth={1.75} />
            </div>
            <p className="mt-3 font-mono text-3xl font-bold tracking-tight tabular-nums">
              {targets.length}
            </p>
            <p className="mt-1 font-mono text-xs text-muted-foreground tabular-nums">
              <span className="text-primary">{authorizedTargetsCount}</span> authorized
            </p>
          </Link>

          <Link
            to="/scans"
            className="group flex flex-col justify-between rounded-[10px] border border-border bg-card p-6 shadow-card transition-all duration-150 hover:bg-surface-elevated hover:shadow-card-hover"
          >
            <div className="flex items-center justify-between">
              <span className="text-xs font-medium tracking-wider text-muted-foreground uppercase">
                Scans Run
              </span>
              <Activity className="size-[22px] text-muted-foreground" strokeWidth={1.75} />
            </div>
            <p className="mt-3 font-mono text-3xl font-bold tracking-tight tabular-nums">
              {scans.length}
            </p>
            <p className="mt-1 font-mono text-xs text-muted-foreground tabular-nums">
              {scanStats.completed} completed &middot; {scanStats.running} active
            </p>
          </Link>

          <Link
            to="/findings"
            className={cn(
              'group flex flex-col justify-between rounded-[10px] border p-6 shadow-card transition-all duration-150 hover:bg-surface-elevated hover:shadow-card-hover',
              hasCritical
                ? 'border-severity-critical-border bg-severity-critical-bg/20'
                : hasHigh
                  ? 'border-severity-high-border bg-severity-high-bg/20'
                  : 'border-border bg-card',
            )}
          >
            <div
              className="flex items-center justify-between"
              title="Open findings across all historical scans (up to 500 most recent)"
            >
              <span className="text-xs font-medium tracking-wider text-muted-foreground uppercase">
                Historical Open Findings
              </span>
              <ShieldAlert
                className={cn(
                  'size-[22px]',
                  hasCritical
                    ? 'text-severity-critical'
                    : hasHigh
                      ? 'text-severity-high'
                      : 'text-muted-foreground',
                )}
                strokeWidth={1.75}
              />
            </div>
            <p
              className={cn(
                'mt-3 font-mono text-3xl font-bold tracking-tight tabular-nums',
                hasCritical
                  ? 'text-severity-critical'
                  : hasHigh
                    ? 'text-severity-high'
                    : 'text-foreground',
              )}
            >
              {openFindings.length}
            </p>
            <p className="mt-1 font-mono text-xs text-muted-foreground tabular-nums">
              {severityCounts.critical} critical &middot; {severityCounts.high} high &middot; all
              scans
            </p>
          </Link>
        </div>
      )}

      {/* Charts + Recent Scans */}
      <div className="grid gap-6 lg:grid-cols-5">
        <section className="rounded-xl border border-border bg-card p-5 shadow-card lg:col-span-2">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold tracking-tight">Open Findings by Severity</h2>
              <p className="text-xs text-muted-foreground">
                Distribution across historical open findings
              </p>
            </div>
            <Link
              to="/findings"
              className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
            >
              <span>View all</span>
              <ArrowRight className="size-3" />
            </Link>
          </div>

          {openFindingsQuery.isPending ? (
            <div className="mt-6 flex flex-col items-center gap-4">
              <Skeleton className="size-44 rounded-full" />
              <Skeleton className="h-4 w-full" />
            </div>
          ) : chartData.length === 0 ? (
            <EmptyState
              className="mt-4 py-8"
              icon={ShieldAlert}
              title="No open findings"
              description="Run a scan on an authorized target to populate severity metrics."
            />
          ) : (
            <div className="mt-5 flex flex-col items-center gap-5 sm:flex-row">
              <div className="relative h-48 w-48 shrink-0">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={chartData}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={54}
                      outerRadius={80}
                      paddingAngle={2}
                      stroke="none"
                    >
                      {chartData.map((entry) => (
                        <Cell key={entry.severity} fill={entry.color} />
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
                    {openFindings.length}
                  </span>
                  <span className="text-[11px] font-medium tracking-wide text-muted-foreground uppercase">
                    Open
                  </span>
                </div>
              </div>

              <ul className="w-full flex-1 space-y-2" aria-label="Severity legend">
                {SEVERITIES.map((sev) => (
                  <li
                    key={sev}
                    className="flex items-center justify-between gap-2 rounded-md px-2 py-1 text-xs transition-colors hover:bg-surface-elevated"
                  >
                    <span className="flex items-center gap-2 text-muted-foreground">
                      <span
                        className="size-2.5 shrink-0 rounded-full"
                        style={{ backgroundColor: SEVERITY_COLORS[sev] }}
                      />
                      <span className="font-medium capitalize text-foreground">{sev}</span>
                    </span>
                    <span className="font-mono font-semibold text-foreground tabular-nums">
                      {severityCounts[sev]}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        <section className="rounded-xl border border-border bg-card p-5 shadow-card lg:col-span-3">
          <div className="flex items-center justify-between">
            <div>
              <h2 className="text-base font-semibold tracking-tight">Recent Scans</h2>
              <p className="text-xs text-muted-foreground">Latest assessment runs and outcomes</p>
            </div>
            <Link
              to="/scans"
              className="inline-flex items-center gap-1 text-xs font-medium text-muted-foreground transition-colors hover:text-primary"
            >
              <span>All scans</span>
              <ArrowRight className="size-3" />
            </Link>
          </div>

          {scansQuery.isPending ? (
            <div className="mt-4 space-y-2.5">
              <Skeleton className="h-12 w-full rounded-lg" />
              <Skeleton className="h-12 w-full rounded-lg" />
              <Skeleton className="h-12 w-full rounded-lg" />
            </div>
          ) : recentScans.length === 0 ? (
            <EmptyState
              className="mt-4 py-10"
              icon={Activity}
              title="No scans recorded yet"
              description="Configure an authorized target and launch your first security scan."
              action={
                <Link to="/scans/new">
                  <Button size="sm">
                    <Plus className="size-4" strokeWidth={1.75} />
                    <span>Launch First Scan</span>
                  </Button>
                </Link>
              }
            />
          ) : (
            <div className="mt-4 overflow-hidden rounded-lg border border-border/80">
              <table className="w-full border-collapse text-left text-sm">
                <thead className="bg-surface-recessed">
                  <tr className="border-b border-border/80 text-[11px] font-semibold tracking-wider text-muted-foreground uppercase">
                    <th className="px-3.5 py-2">Target &amp; Run</th>
                    <th className="px-3.5 py-2 text-right">Findings</th>
                    <th className="px-3.5 py-2 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border/70">
                  {recentScans.map((scan) => (
                    <tr
                      key={scan.id}
                      className="transition-colors duration-150 hover:bg-surface-elevated"
                    >
                      <td className="px-3.5 py-2.5">
                        <Link
                          to={`/scans/${scan.id}`}
                          className="block font-medium text-foreground hover:text-primary"
                        >
                          {targetNameById.get(scan.target_id) ?? 'Unknown Target'}
                        </Link>
                        <div className="mt-0.5 flex items-center gap-1.5 text-[11px] text-muted-foreground/80">
                          <CopyableId id={scan.id} />
                          <span>&middot;</span>
                          <span>{new Date(scan.created_at).toLocaleString()}</span>
                        </div>
                      </td>
                      <td className="px-3.5 py-2.5 text-right font-mono text-xs font-medium text-foreground tabular-nums">
                        {scan.totals?.finding ?? 0}
                      </td>
                      <td className="px-3.5 py-2.5 text-right">
                        <StatusBadge status={scan.status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {/* Target Security Scorecards */}
      <section className="rounded-xl border border-border bg-card p-5 shadow-card">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold tracking-tight">Target Security Scorecards</h2>
            <p className="text-xs text-muted-foreground">
              Latest A&ndash;F posture grades from each target&rsquo;s most recent completed scan
            </p>
          </div>
          <Link
            to="/targets"
            className="inline-flex items-center gap-1 text-xs font-medium text-primary hover:underline"
          >
            <span>All targets</span>
            <ArrowRight className="size-3" />
          </Link>
        </div>

        {targetsQuery.isPending || scansQuery.isPending ? (
          <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            <Skeleton className="h-20 w-full rounded-xl" />
            <Skeleton className="h-20 w-full rounded-xl" />
          </div>
        ) : targetsWithCompletedScans.length === 0 ? (
          <EmptyState
            className="mt-4 py-8"
            icon={Award}
            title="No completed scans yet"
            description="Complete a scan on an authorized target to generate its security scorecard."
          />
        ) : (
          <div className="mt-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {targetsWithCompletedScans.map((target, idx) => {
              const q = scorecardQueries[idx]
              if (!q || q.isPending) {
                return <Skeleton key={target.id} className="h-20 w-full rounded-xl" />
              }
              if (q.isError || !q.data) {
                return (
                  <div
                    key={target.id}
                    className="rounded-xl border border-status-danger-border bg-status-danger-bg/40 p-4 text-xs text-status-danger"
                  >
                    {target.name}: failed to load scorecard
                  </div>
                )
              }
              const sc = q.data
              const scanDate = scanDateById.get(sc.scan_id) ?? sc.calculated_at
              return (
                <Link
                  key={target.id}
                  to={`/targets/${target.id}`}
                  className="group flex items-center justify-between gap-3 rounded-xl border border-border bg-surface-recessed p-4 transition-all duration-150 hover:border-primary/40 hover:bg-surface-elevated"
                >
                  <div className="min-w-0">
                    <p className="truncate text-sm font-semibold text-foreground">{target.name}</p>
                    <p className="mt-0.5 font-mono text-xs text-muted-foreground tabular-nums">
                      {sc.score}/100 &middot; {sc.open_findings} open
                    </p>
                    <p className="mt-0.5 text-[11px] text-muted-foreground">
                      Scan {new Date(scanDate).toLocaleDateString()}
                    </p>
                  </div>
                  <ScorecardBadge grade={sc.grade} size="md" />
                </Link>
              )
            })}
          </div>
        )}
      </section>

      {/* Assessment Intelligence */}
      <AssessmentIntelligenceSection
        title="Assessment Intelligence"
        data={intelligenceQuery.data}
        isPending={intelligenceQuery.isPending}
        isError={intelligenceQuery.isError}
        errorMessage={intelligenceQuery.error?.message}
      />

      {/* Backend Connectivity */}
      <section className="rounded-[10px] border border-border bg-card p-6 shadow-card">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="min-w-0 space-y-1.5">
            <h2 className="text-[11px] font-semibold tracking-wider text-muted-foreground uppercase">
              Backend Connectivity
            </h2>
            <div className="font-mono text-xs">
              {healthQuery.isPending && <Skeleton className="h-5 w-48" />}
              {healthQuery.isSuccess && (
                <div className="flex flex-wrap items-center gap-3">
                  <StatusBadge status="passed" />
                  <span className="font-semibold text-status-success">
                    Backend: OK &middot; Database: {healthQuery.data.database.status.toUpperCase()}
                  </span>
                  <span className="text-muted-foreground">
                    Optional AI ({healthQuery.data.ai_service.provider}):{' '}
                    {healthQuery.data.ai_service.status}
                  </span>
                </div>
              )}
              {healthQuery.isError && (
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <StatusBadge status="failed" />
                    <span className="font-semibold text-status-danger">
                      Backend connectivity check failed
                    </span>
                  </div>
                  <p className="text-xs text-muted-foreground">{healthQuery.error.message}</p>
                </div>
              )}
            </div>
          </div>

          <Button
            variant="outline"
            size="sm"
            onClick={() => void healthQuery.refetch()}
            disabled={healthQuery.isFetching}
          >
            <RefreshCw className={healthQuery.isFetching ? 'size-3.5 animate-spin' : 'size-3.5'} />
            <span>Recheck status</span>
          </Button>
        </div>
      </section>
    </div>
  )
}
