import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import {
  ArrowLeft,
  CheckCircle2,
  Compass,
  Play,
  ShieldCheck,
  Smartphone,
  Trash2,
  TrendingUp,
  UploadCloud,
} from 'lucide-react'
import { useMemo, useRef, useState, type DragEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  Area,
  AreaChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

import { AssessmentIntelligenceSection } from '@/components/AssessmentIntelligenceSection'
import { AuthProfilesSection } from '@/components/AuthProfilesSection'
import { ConfirmDialog } from '@/components/ConfirmDialog'
import { DataTable, type DataTableColumn } from '@/components/DataTable'
import { EmptyState } from '@/components/EmptyState'
import { ScorecardBadge, TargetScorecardCard } from '@/components/ScorecardBadge'
import { SeverityBadge } from '@/components/SeverityBadge'
import { Skeleton, TableSkeleton } from '@/components/Skeleton'
import { useToast } from '@/components/ToastProvider'
import { Button } from '@/components/ui/button'
import {
  api,
  type EndpointRead,
  type TargetApkDiscoverResponse,
  type TargetImportResponse,
} from '@/lib/api'
import { cn } from '@/lib/utils'

const METHOD_COLORS: Record<string, string> = {
  GET: 'text-severity-low',
  POST: 'text-status-success',
  PUT: 'text-severity-medium',
  PATCH: 'text-severity-high',
  DELETE: 'text-severity-critical',
}

export function TargetDetailPage() {
  const { targetId = '' } = useParams()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { pushToast } = useToast()

  const fileInputRef = useRef<HTMLInputElement>(null)
  const [authChecked, setAuthChecked] = useState(false)
  const [dragging, setDragging] = useState(false)
  const [lastImport, setLastImport] = useState<TargetImportResponse | null>(null)
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false)
  const [discoverOpen, setDiscoverOpen] = useState(false)
  const [discoverActive, setDiscoverActive] = useState(false)
  const [confirmActiveDiscovery, setConfirmActiveDiscovery] = useState(false)
  const [sourceFilter, setSourceFilter] = useState<'all' | 'discovered' | 'manual'>('all')
  const [activeTab, setActiveTab] = useState<'overview' | 'trend'>('overview')
  const [graphqlUrl, setGraphqlUrl] = useState('')
  const [graphqlAuthId, setGraphqlAuthId] = useState('')
  const [techStackDraft, setTechStackDraft] = useState<string | null>(null)
  const apkInputRef = useRef<HTMLInputElement>(null)
  const [apkResult, setApkResult] = useState<TargetApkDiscoverResponse | null>(null)
  const [selectedApkPaths, setSelectedApkPaths] = useState<string[]>([])

  const targetQuery = useQuery({
    queryKey: ['target', targetId],
    queryFn: () => api.getTarget(targetId),
    enabled: Boolean(targetId),
  })

  const endpointsQuery = useQuery({
    queryKey: ['endpoints', targetId],
    queryFn: () => api.listEndpoints({ target_id: targetId }),
    enabled: Boolean(targetId),
  })

  const trendQuery = useQuery({
    queryKey: ['target-trend', targetId],
    queryFn: () => api.getTargetTrend(targetId),
    enabled: Boolean(targetId && activeTab === 'trend'),
  })

  const authProfilesQuery = useQuery({
    queryKey: ['auth-profiles', targetId],
    queryFn: () => api.listAuthProfiles(targetId),
    enabled: Boolean(targetId),
  })

  const scorecardQuery = useQuery({
    queryKey: ['target-scorecard', targetId],
    queryFn: () => api.getTargetScorecard(targetId),
    enabled: Boolean(targetId),
    retry: false,
  })

  const targetIntelligenceQuery = useQuery({
    queryKey: ['target-intelligence', targetId],
    queryFn: () => api.getTargetIntelligence(targetId),
    enabled: Boolean(targetId),
  })

  const authorizeMutation = useMutation({
    mutationFn: () => api.authorizeTarget(targetId, { confirm: true }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['target', targetId] })
      void queryClient.invalidateQueries({ queryKey: ['targets'] })
      pushToast({ title: 'Target authorized for scanning', variant: 'success' })
    },
  })

  const importMutation = useMutation({
    mutationFn: (file: File) => api.importTargetFile(targetId, file),
    onSuccess: (res) => {
      setLastImport(res)
      void queryClient.invalidateQueries({ queryKey: ['endpoints', targetId] })
      pushToast({
        title: `Imported ${res.endpoints_created} new endpoint(s)`,
        description: `Detected ${res.format} (${res.endpoints_parsed} parsed).`,
        variant: 'success',
      })
    },
  })

  const importGraphQLMutation = useMutation({
    mutationFn: () =>
      api.importTargetGraphQL(targetId, {
        url: graphqlUrl.trim() || `${targetQuery.data?.base_url.replace(/\/$/, '')}/graphql`,
        auth_profile_id: graphqlAuthId || null,
      }),
    onSuccess: (res) => {
      setLastImport(res)
      void queryClient.invalidateQueries({ queryKey: ['endpoints', targetId] })
      pushToast({
        title: `Imported ${res.endpoints_created} GraphQL endpoint(s)`,
        description: `${res.endpoints_parsed} operation(s) parsed.`,
        variant: 'success',
      })
    },
  })

  const discoverMutation = useMutation({
    mutationFn: () =>
      api.discoverTarget(targetId, {
        active: discoverActive,
        confirm_active: discoverActive ? confirmActiveDiscovery : false,
      }),
    onSuccess: (res) => {
      setDiscoverOpen(false)
      setDiscoverActive(false)
      setConfirmActiveDiscovery(false)
      void queryClient.invalidateQueries({ queryKey: ['endpoints', targetId] })
      pushToast({
        title: `Discovered ${res.endpoints_created} new endpoint(s)`,
        description: `${res.endpoints_discovered} total found (${res.active ? 'passive + active' : 'passive only'}).`,
        variant: 'success',
      })
    },
  })

  const mutateToggleMutation = useMutation({
    mutationFn: ({ id, next }: { id: string; next: boolean }) =>
      api.setEndpointSafeToMutate(id, next),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['endpoints', targetId] })
    },
  })

  const deleteTargetMutation = useMutation({
    mutationFn: () => api.deleteTarget(targetId),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['targets'] })
      pushToast({ title: 'Target deleted', variant: 'success' })
      void navigate('/targets')
    },
  })

  const updateTechStackMutation = useMutation({
    mutationFn: (techStack: string | null) => api.updateTarget(targetId, { tech_stack: techStack }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['target', targetId] })
      pushToast({ title: 'Tech stack saved', variant: 'success' })
    },
  })

  const apkUploadMutation = useMutation({
    mutationFn: (file: File) => api.discoverTargetApk(targetId, file),
    onSuccess: (res) => {
      setApkResult(res)
      setSelectedApkPaths(res.candidate_endpoints.map((ep) => ep.path))
      pushToast({
        title: `Analyzed APK (${res.candidate_endpoints.length} candidate endpoint(s))`,
        description: `${res.secret_findings.length} potential hardcoded secret(s) flagged.`,
        variant: 'success',
      })
    },
  })

  const confirmApkMutation = useMutation({
    mutationFn: () => {
      const chosen = (apkResult?.candidate_endpoints ?? []).filter((ep) =>
        selectedApkPaths.includes(ep.path),
      )
      return api.confirmTargetApkEndpoints(
        targetId,
        chosen.map((ep) => ({ method: ep.method, path: ep.path, summary: ep.summary })),
      )
    },
    onSuccess: (res) => {
      setLastImport(res)
      setApkResult(null)
      setSelectedApkPaths([])
      void queryClient.invalidateQueries({ queryKey: ['endpoints', targetId] })
      pushToast({
        title: `Confirmed ${res.endpoints_created} APK endpoint(s)`,
        variant: 'success',
      })
    },
  })

  const handleFile = (file: File | undefined) => {
    if (!file) return
    importMutation.mutate(file)
  }

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault()
    setDragging(false)
    handleFile(event.dataTransfer.files?.[0])
  }

  const endpointColumns: DataTableColumn<EndpointRead>[] = useMemo(
    () => [
      {
        id: 'method',
        header: 'Method',
        accessor: (ep) => ep.method,
        cell: (ep) => (
          <span className={cn('font-mono text-xs font-semibold', METHOD_COLORS[ep.method])}>
            {ep.method}
          </span>
        ),
        sortable: true,
      },
      {
        id: 'path',
        header: 'Path',
        accessor: (ep) => ep.path,
        cell: (ep) => (
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs">{ep.path}</span>
            {ep.protocol === 'graphql' && (
              <span className="rounded bg-primary/15 px-1.5 py-0.5 font-mono text-[10px] font-medium text-primary uppercase">
                graphql
              </span>
            )}
          </div>
        ),
        sortable: true,
      },
      {
        id: 'source',
        header: 'Source',
        accessor: (ep) => ep.source,
        cell: (ep) => (
          <span className="rounded-md border border-border bg-muted px-1.5 py-0.5 font-mono text-[11px] uppercase">
            {ep.source}
          </span>
        ),
        sortable: true,
      },
      {
        id: 'requires_auth',
        header: 'Auth',
        accessor: (ep) => (ep.requires_auth ? 'required' : 'public'),
        cell: (ep) =>
          ep.requires_auth ? (
            <span className="text-xs text-foreground">Required</span>
          ) : (
            <span className="text-xs text-muted-foreground">Public</span>
          ),
        sortable: true,
      },
      {
        id: 'safe_to_mutate',
        header: 'Safe to mutate',
        accessor: (ep) => (ep.safe_to_mutate ? 'yes' : 'no'),
        cell: (ep) => (
          <button
            type="button"
            role="switch"
            aria-checked={ep.safe_to_mutate}
            onClick={() => mutateToggleMutation.mutate({ id: ep.id, next: !ep.safe_to_mutate })}
            className={cn(
              'rounded-md border px-2 py-0.5 text-xs font-medium transition-colors',
              ep.safe_to_mutate
                ? 'border-status-success-border bg-status-success-bg text-status-success'
                : 'border-border bg-muted/50 text-muted-foreground hover:text-foreground',
            )}
          >
            {ep.safe_to_mutate ? 'Safe' : 'Protected'}
          </button>
        ),
        sortable: true,
      },
    ],
    [mutateToggleMutation],
  )

  if (targetQuery.isPending) {
    return (
      <div className="mx-auto max-w-6xl space-y-6">
        <Skeleton className="h-8 w-64" />
        <TableSkeleton rows={4} />
      </div>
    )
  }

  if (targetQuery.isError || !targetQuery.data) {
    return (
      <div className="mx-auto max-w-4xl space-y-4">
        <Link
          to="/targets"
          className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground"
        >
          <ArrowLeft className="size-4" />
          Back to Targets
        </Link>
        <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
          Failed to load target: {targetQuery.error?.message ?? 'Target not found'}
        </div>
      </div>
    )
  }

  const target = targetQuery.data

  return (
    <div className="mx-auto max-w-6xl space-y-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-[28px] leading-tight font-bold tracking-tight">{target.name}</h1>
            <span
              className={
                target.authorized_confirmed
                  ? 'inline-flex items-center rounded-md border border-status-success-border bg-status-success-bg px-2 py-0.5 text-xs font-medium text-status-success'
                  : 'inline-flex items-center rounded-md border border-status-warning-border bg-status-warning-bg px-2 py-0.5 text-xs font-medium text-status-warning'
              }
            >
              {target.authorized_confirmed ? 'Authorized' : 'Pending Authorization'}
            </span>
          </div>
          <p className="font-mono text-xs text-muted-foreground">
            {target.base_url} &middot; Scope: {target.allowed_hosts.join(', ') || 'none'}
          </p>
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <label htmlFor="target-tech-stack" className="text-xs text-muted-foreground">
              Tech stack (optional):
            </label>
            <input
              id="target-tech-stack"
              type="text"
              value={techStackDraft ?? target.tech_stack ?? ''}
              onChange={(e) => setTechStackDraft(e.target.value)}
              placeholder="e.g. Flask + SQLAlchemy, Express + Mongoose"
              className="h-7 w-64 rounded-md border border-input bg-background px-2.5 text-xs text-foreground placeholder:text-muted-foreground focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
            />
            <Button
              type="button"
              size="xs"
              variant="outline"
              disabled={updateTechStackMutation.isPending}
              onClick={() =>
                updateTechStackMutation.mutate(
                  (techStackDraft ?? target.tech_stack ?? '').trim() || null,
                )
              }
            >
              {updateTechStackMutation.isPending ? 'Saving...' : 'Save'}
            </Button>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={!target.authorized_confirmed}
            onClick={() => setDiscoverOpen(true)}
          >
            <Compass className="size-4" />
            <span>Discover Endpoints</span>
          </Button>
          <Link to={`/scans/new?targetId=${target.id}`}>
            <Button size="sm" disabled={!target.authorized_confirmed}>
              <Play className="size-4" />
              <span>New Scan</span>
            </Button>
          </Link>
          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setConfirmDeleteOpen(true)}
          >
            <Trash2 className="size-4 text-status-danger" />
            <span>Delete</span>
          </Button>
        </div>
      </div>

      {/* Authorization Gate */}
      <section
        className={cn(
          'rounded-xl border p-5',
          target.authorized_confirmed
            ? 'border-status-success-border bg-status-success-bg/40'
            : 'border-status-warning-border bg-status-warning-bg/40',
        )}
      >
        {target.authorized_confirmed ? (
          <div className="flex items-center gap-3">
            <ShieldCheck className="size-5 shrink-0 text-status-success" />
            <div>
              <p className="text-sm font-semibold text-status-success">
                Target authorized for scanning
              </p>
              <p className="text-xs text-muted-foreground">
                Confirmed at{' '}
                {target.authorized_at ? new Date(target.authorized_at).toLocaleString() : 'N/A'}.
              </p>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            <div>
              <h2 className="text-sm font-semibold text-status-warning">
                Authorization required before scanning
              </h2>
              <p className="mt-0.5 text-xs text-muted-foreground">
                Scanning is blocked by both the API and engine until you explicitly confirm
                authorization.
              </p>
            </div>
            <label className="flex cursor-pointer items-center gap-2.5 text-sm font-medium">
              <input
                type="checkbox"
                checked={authChecked}
                onChange={(e) => setAuthChecked(e.target.checked)}
                className="size-4 rounded border-input accent-primary"
              />
              <span>I own this API or have written permission to test it</span>
            </label>
            <Button
              type="button"
              size="sm"
              disabled={!authChecked || authorizeMutation.isPending}
              onClick={() => authorizeMutation.mutate()}
            >
              <ShieldCheck className="size-4" />
              <span>{authorizeMutation.isPending ? 'Authorizing...' : 'Authorize target'}</span>
            </Button>
          </div>
        )}
      </section>

      {/* Security Scorecard */}
      {scorecardQuery.isPending && <Skeleton className="h-24 w-full rounded-xl" />}
      {scorecardQuery.isSuccess && <TargetScorecardCard scorecard={scorecardQuery.data} />}
      {scorecardQuery.isError && (
        <EmptyState
          className="py-6"
          icon={ShieldCheck}
          title="No security scorecard yet"
          description="Run and complete a scan on this target to generate its A–F security grade."
        />
      )}

      {/* Target Assessment Intelligence */}
      {activeTab === 'overview' && (
        <AssessmentIntelligenceSection
          title="Target Assessment Intelligence"
          data={targetIntelligenceQuery.data}
          isPending={targetIntelligenceQuery.isPending}
          isError={targetIntelligenceQuery.isError}
          errorMessage={targetIntelligenceQuery.error?.message}
          emptyTitle="Target not yet assessed"
          emptyDescription="Run and complete a scan on this target to view OWASP coverage, CWE distribution, endpoint risk, and remediation progress."
        />
      )}

      {/* Tabs */}
      <div className="flex gap-1 border-b border-border" role="tablist">
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'overview'}
          onClick={() => setActiveTab('overview')}
          className={cn(
            'border-b-2 px-4 py-2 text-sm font-medium transition-colors',
            activeTab === 'overview'
              ? 'border-primary text-primary'
              : 'border-transparent text-muted-foreground hover:text-foreground',
          )}
        >
          Endpoints &amp; Auth
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={activeTab === 'trend'}
          onClick={() => setActiveTab('trend')}
          className={cn(
            'inline-flex items-center gap-1.5 border-b-2 px-4 py-2 text-sm font-medium transition-colors',
            activeTab === 'trend'
              ? 'border-primary text-primary'
              : 'border-transparent text-muted-foreground hover:text-foreground',
          )}
        >
          <TrendingUp className="size-4" />
          <span>Trend</span>
        </button>
      </div>

      {activeTab === 'trend' ? (
        <section className="space-y-4 rounded-xl border border-border bg-card p-5">
          <div>
            <h2 className="text-base font-semibold tracking-tight">Security Posture Trend</h2>
            <p className="text-sm text-muted-foreground">
              Critical, High, Medium, and Low finding counts across scans over time.
            </p>
          </div>

          {trendQuery.isPending && <TableSkeleton rows={4} />}
          {trendQuery.isError && (
            <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
              Failed to load trend data: {trendQuery.error.message}
            </div>
          )}
          {trendQuery.isSuccess && trendQuery.data.length < 2 && (
            <EmptyState
              icon={TrendingUp}
              title={
                trendQuery.data.length === 0
                  ? 'No scans recorded for this target'
                  : 'Only 1 scan recorded so far'
              }
              description="Run at least 2 scans on this target to chart how findings evolve over time."
              action={
                target.authorized_confirmed ? (
                  <Link to={`/scans/new?targetId=${target.id}`}>
                    <Button size="sm">
                      <Play className="size-3.5" />
                      <span>Run Scan</span>
                    </Button>
                  </Link>
                ) : undefined
              }
            />
          )}
          {trendQuery.isSuccess && trendQuery.data.length >= 2 && (
            <div className="space-y-5">
              {trendQuery.data.some((pt) => pt.grade !== null && pt.grade !== undefined) && (
                <div className="space-y-2">
                  <p className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                    Grade History (Completed Scans)
                  </p>
                  <div className="flex flex-wrap gap-2">
                    {trendQuery.data
                      .filter((pt) => pt.grade !== null && pt.grade !== undefined)
                      .map((pt) => (
                        <div
                          key={pt.scan_id}
                          className="flex items-center gap-2 rounded-lg border border-border bg-muted/30 px-2.5 py-1.5 text-xs"
                        >
                          <ScorecardBadge grade={pt.grade ?? 'F'} size="sm" />
                          <div className="font-mono">
                            <span className="font-semibold tabular-nums">{pt.score}/100</span>
                            <span className="block text-[10px] text-muted-foreground">
                              {new Date(pt.created_at).toLocaleDateString()}
                            </span>
                          </div>
                        </div>
                      ))}
                  </div>
                </div>
              )}

              <div className="h-80 w-full pt-2">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart
                    data={trendQuery.data.map((pt) => ({
                      ...pt,
                      label: new Date(pt.created_at).toLocaleDateString(undefined, {
                        month: 'short',
                        day: 'numeric',
                        hour: '2-digit',
                        minute: '2-digit',
                      }),
                    }))}
                    margin={{ top: 10, right: 16, left: 0, bottom: 0 }}
                  >
                    <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                    <XAxis
                      dataKey="label"
                      tick={{ fontSize: 11, fill: 'var(--muted-foreground)' }}
                      stroke="var(--border)"
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fontSize: 11, fill: 'var(--muted-foreground)' }}
                      stroke="var(--border)"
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
                    <Legend wrapperStyle={{ fontSize: '0.75rem' }} />
                    <Area
                      type="monotone"
                      dataKey="critical"
                      name="Critical"
                      stroke="var(--severity-critical)"
                      fill="var(--severity-critical)"
                      fillOpacity={0.18}
                      strokeWidth={2}
                    />
                    <Area
                      type="monotone"
                      dataKey="high"
                      name="High"
                      stroke="var(--severity-high)"
                      fill="var(--severity-high)"
                      fillOpacity={0.16}
                      strokeWidth={2}
                    />
                    <Area
                      type="monotone"
                      dataKey="medium"
                      name="Medium"
                      stroke="var(--severity-medium)"
                      fill="var(--severity-medium)"
                      fillOpacity={0.14}
                      strokeWidth={2}
                    />
                    <Area
                      type="monotone"
                      dataKey="low"
                      name="Low"
                      stroke="var(--severity-low)"
                      fill="var(--severity-low)"
                      fillOpacity={0.12}
                      strokeWidth={2}
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          )}
        </section>
      ) : (
        <>
          {/* Drag-and-Drop Spec Import */}
          <section className="space-y-3 rounded-xl border border-border bg-card p-5">
            <div>
              <h2 className="text-base font-semibold tracking-tight">Import Endpoints</h2>
              <p className="text-sm text-muted-foreground">
                Supports <strong>OpenAPI 3.0/3.1</strong> (JSON/YAML), <strong>Swagger 2.0</strong>,{' '}
                <strong>Postman Collection v2.0/v2.1</strong>, and <strong>HAR 1.2</strong>. Tokens
                and secrets in Postman/HAR imports are automatically redacted.
              </p>
            </div>

            <div
              onDragOver={(e) => {
                e.preventDefault()
                setDragging(true)
              }}
              onDragLeave={() => setDragging(false)}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault()
                  fileInputRef.current?.click()
                }
              }}
              className={cn(
                'flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-8 text-center transition-colors',
                dragging
                  ? 'border-status-active bg-status-active-bg/40'
                  : 'border-border bg-muted/20 hover:bg-muted/40',
              )}
            >
              <UploadCloud className="mb-2 size-7 text-muted-foreground" />
              <p className="text-sm font-medium">
                {importMutation.isPending
                  ? 'Importing specification...'
                  : 'Drag and drop a spec file here, or click to browse'}
              </p>
              <p className="mt-1 text-xs text-muted-foreground">
                Max 10 MB &middot; OpenAPI (.json, .yaml, .yml), Postman (.json), HAR (.har)
              </p>
              <input
                ref={fileInputRef}
                type="file"
                accept=".json,.yaml,.yml,.har"
                className="hidden"
                onChange={(e) => {
                  handleFile(e.target.files?.[0])
                  e.target.value = ''
                }}
              />
            </div>

            <div className="rounded-lg border border-border bg-muted/20 p-4">
              <p className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                Or introspect a GraphQL endpoint
              </p>
              <div className="mt-2.5 flex flex-wrap items-center gap-2">
                <input
                  type="url"
                  value={graphqlUrl}
                  onChange={(e) => setGraphqlUrl(e.target.value)}
                  placeholder={`${target.base_url.replace(/\/$/, '')}/graphql`}
                  aria-label="GraphQL endpoint URL"
                  className="h-8 min-w-[240px] flex-1 rounded-lg border border-input bg-background px-3 font-mono text-xs text-foreground placeholder:text-muted-foreground focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
                />
                <select
                  value={graphqlAuthId}
                  onChange={(e) => setGraphqlAuthId(e.target.value)}
                  aria-label="Optional GraphQL auth profile"
                  className="h-8 rounded-lg border border-input bg-background px-2.5 text-xs text-foreground"
                >
                  <option value="">No auth profile</option>
                  {(authProfilesQuery.data ?? []).map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.label} ({p.type})
                    </option>
                  ))}
                </select>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  disabled={importGraphQLMutation.isPending}
                  onClick={() => importGraphQLMutation.mutate()}
                >
                  <span>
                    {importGraphQLMutation.isPending ? 'Introspecting...' : 'Introspect GraphQL'}
                  </span>
                </Button>
              </div>
            </div>

            <div className="space-y-3 rounded-lg border border-border bg-muted/20 p-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <p className="flex items-center gap-1.5 text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                    <Smartphone className="size-3.5" />
                    <span>Upload APK for static analysis</span>
                  </p>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    Pure static analysis via androguard (max 150 MB, zero network calls). Extracts
                    candidate URLs/endpoints and flags hardcoded secrets for review.
                  </p>
                </div>
                <div>
                  <input
                    ref={apkInputRef}
                    type="file"
                    accept=".apk"
                    className="hidden"
                    onChange={(e) => {
                      const f = e.target.files?.[0]
                      if (f) apkUploadMutation.mutate(f)
                      e.target.value = ''
                    }}
                  />
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={apkUploadMutation.isPending}
                    onClick={() => apkInputRef.current?.click()}
                  >
                    <Smartphone className="size-3.5" />
                    <span>{apkUploadMutation.isPending ? 'Analyzing APK...' : 'Choose .apk'}</span>
                  </Button>
                </div>
              </div>

              {apkResult && (
                <div className="space-y-3 border-t border-border pt-3 text-xs">
                  <div className="flex flex-wrap items-center gap-2 text-muted-foreground">
                    <span>
                      Package:{' '}
                      <strong className="font-mono text-foreground">
                        {apkResult.package_name ?? 'unknown'}
                      </strong>
                    </span>
                    <span>&middot;</span>
                    <span>{apkResult.permissions.length} permission(s)</span>
                    <span>&middot;</span>
                    <span>{apkResult.exported_components.length} exported component(s)</span>
                    {apkResult.cleartext_traffic_permitted && (
                      <span className="rounded border border-status-warning-border bg-status-warning-bg px-1.5 py-0.5 text-status-warning">
                        Cleartext traffic permitted
                      </span>
                    )}
                  </div>

                  {apkResult.secret_findings.length > 0 && (
                    <div className="space-y-1.5 rounded-md border border-border bg-card p-3">
                      <p className="font-semibold text-foreground">
                        Hardcoded Secret Findings ({apkResult.secret_findings.length})
                      </p>
                      <ul className="space-y-1">
                        {apkResult.secret_findings.map((sec, idx) => (
                          <li key={idx} className="flex flex-wrap items-center gap-2">
                            <SeverityBadge severity="info" />
                            <span className="font-medium">{sec.kind}</span>
                            <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                              {sec.masked_preview}
                            </code>
                            <span className="text-muted-foreground">({sec.location})</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {apkResult.candidate_base_urls.length > 0 && (
                    <div>
                      <p className="font-semibold text-foreground">Candidate Base URLs</p>
                      <div className="mt-1 flex flex-wrap gap-1.5">
                        {apkResult.candidate_base_urls.map((u) => (
                          <span
                            key={u}
                            className="rounded border border-border bg-background px-2 py-0.5 font-mono text-[11px]"
                          >
                            {u}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="space-y-2">
                    <div className="flex items-center justify-between">
                      <p className="font-semibold text-foreground">
                        Candidate Endpoints ({apkResult.candidate_endpoints.length})
                      </p>
                      {apkResult.candidate_endpoints.length > 0 && (
                        <Button
                          type="button"
                          size="xs"
                          disabled={selectedApkPaths.length === 0 || confirmApkMutation.isPending}
                          onClick={() => confirmApkMutation.mutate()}
                        >
                          {confirmApkMutation.isPending
                            ? 'Confirming...'
                            : `Confirm selected as endpoints (${selectedApkPaths.length})`}
                        </Button>
                      )}
                    </div>

                    {apkResult.candidate_endpoints.length === 0 ? (
                      <p className="text-muted-foreground">
                        No API endpoint paths extracted from this APK.
                      </p>
                    ) : (
                      <div className="max-h-48 space-y-1 overflow-y-auto rounded-md border border-border bg-background p-2">
                        {apkResult.candidate_endpoints.map((ep) => {
                          const checked = selectedApkPaths.includes(ep.path)
                          return (
                            <label
                              key={ep.path}
                              className="flex cursor-pointer items-center gap-2 rounded px-2 py-1 hover:bg-muted/40"
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() =>
                                  setSelectedApkPaths((prev) =>
                                    checked
                                      ? prev.filter((p) => p !== ep.path)
                                      : [...prev, ep.path],
                                  )
                                }
                                className="size-3.5 rounded border-input accent-primary"
                              />
                              <span className="font-mono font-semibold text-primary">
                                {ep.method}
                              </span>
                              <span className="font-mono text-foreground">{ep.path}</span>
                            </label>
                          )
                        })}
                      </div>
                    )}
                  </div>
                </div>
              )}
            </div>

            {lastImport && (
              <div className="space-y-2 rounded-lg border border-status-success-border bg-status-success-bg/30 p-3 text-xs">
                <div className="flex items-center gap-1.5 font-medium text-status-success">
                  <CheckCircle2 className="size-4" />
                  <span>
                    Imported {lastImport.format}: {lastImport.endpoints_created} created /{' '}
                    {lastImport.endpoints_parsed} parsed
                  </span>
                </div>
                {lastImport.warnings.length > 0 && (
                  <div className="rounded-md border border-status-warning-border bg-status-warning-bg/50 p-2.5 text-status-warning">
                    <p className="font-semibold">Import warnings ({lastImport.warnings.length})</p>
                    <ul className="mt-1 list-disc space-y-0.5 pl-5 text-foreground/90">
                      {lastImport.warnings.map((w, idx) => (
                        <li key={idx}>{w}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </section>

          {/* Endpoints Table */}
          <section className="space-y-3 rounded-xl border border-border bg-card p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-base font-semibold tracking-tight">Endpoints</h2>
                <p className="text-sm text-muted-foreground">
                  Mark endpoints &ldquo;Safe to mutate&rdquo; only when write/destructive requests
                  are explicitly permitted.
                </p>
              </div>
              <select
                value={sourceFilter}
                onChange={(e) => setSourceFilter(e.target.value as 'all' | 'discovered' | 'manual')}
                aria-label="Filter endpoints by source"
                className="h-8 rounded-lg border border-input bg-background px-2.5 text-xs text-foreground"
              >
                <option value="all">All sources</option>
                <option value="discovered">Auto-discovered only</option>
                <option value="manual">Manual / Spec imports only</option>
              </select>
            </div>

            {endpointsQuery.isPending && <TableSkeleton rows={4} />}
            {endpointsQuery.isError && (
              <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
                Failed to load endpoints: {endpointsQuery.error.message}
              </div>
            )}
            {endpointsQuery.isSuccess && endpointsQuery.data.length === 0 && (
              <EmptyState
                icon={UploadCloud}
                title="No endpoints imported yet"
                description="Drop an OpenAPI, Postman, or HAR file above, or run Discover Endpoints."
              />
            )}
            {endpointsQuery.isSuccess && endpointsQuery.data.length > 0 && (
              <DataTable
                data={endpointsQuery.data.filter((ep) => {
                  if (sourceFilter === 'discovered') return ep.source === 'discovered'
                  if (sourceFilter === 'manual') return ep.source !== 'discovered'
                  return true
                })}
                columns={endpointColumns}
                getRowKey={(ep) => ep.id}
                searchPlaceholder="Search method, path, or source..."
              />
            )}
          </section>

          {/* Auth Profiles */}
          <AuthProfilesSection targetId={target.id} />
        </>
      )}

      {discoverOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
          aria-labelledby="discover-dialog-title"
        >
          <div className="w-full max-w-md space-y-4 rounded-xl border border-border bg-card p-5 shadow-xl">
            <div>
              <h2 id="discover-dialog-title" className="text-base font-semibold">
                Discover Endpoints
              </h2>
              <p className="mt-1 text-xs text-muted-foreground">
                Passive discovery checks well-known paths (<code>/openapi.json</code>,{' '}
                <code>/swagger.json</code>, <code>/robots.txt</code>, <code>/sitemap.xml</code>)
                within <code>allowed_hosts</code>.
              </p>
            </div>

            <div className="space-y-3 rounded-lg border border-border bg-muted/20 p-3.5 text-xs">
              <label className="flex cursor-pointer items-start gap-2.5">
                <input
                  type="checkbox"
                  checked={discoverActive}
                  onChange={(e) => {
                    setDiscoverActive(e.target.checked)
                    if (!e.target.checked) setConfirmActiveDiscovery(false)
                  }}
                  className="mt-0.5 size-4 rounded border-input accent-primary"
                />
                <span>
                  <span className="font-medium text-foreground">
                    Also run active discovery (crawling + wordlist probing)
                  </span>
                  <span className="mt-0.5 block text-muted-foreground">
                    Probes common API paths and crawls same-origin HTML + inline/linked JS using
                    heuristic regex patterns (not full JS AST parsing).
                  </span>
                </span>
              </label>

              {discoverActive && (
                <label className="flex cursor-pointer items-start gap-2.5 rounded-md border border-status-warning-border bg-status-warning-bg/40 p-2.5">
                  <input
                    type="checkbox"
                    checked={confirmActiveDiscovery}
                    onChange={(e) => setConfirmActiveDiscovery(e.target.checked)}
                    className="mt-0.5 size-4 rounded border-input accent-primary"
                  />
                  <span className="font-medium text-status-warning">
                    I confirm active crawling and wordlist probing are permitted on this target
                  </span>
                </label>
              )}
            </div>

            <div className="flex justify-end gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={() => setDiscoverOpen(false)}
                disabled={discoverMutation.isPending}
              >
                Cancel
              </Button>
              <Button
                type="button"
                size="sm"
                disabled={discoverMutation.isPending || (discoverActive && !confirmActiveDiscovery)}
                onClick={() => discoverMutation.mutate()}
              >
                <Compass className="size-3.5" />
                <span>{discoverMutation.isPending ? 'Discovering...' : 'Run Discovery'}</span>
              </Button>
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={confirmDeleteOpen}
        title="Delete target?"
        description={`Permanently delete "${target.name}" and all associated endpoints, auth profiles, scans, and findings?`}
        confirmLabel="Delete target"
        destructive
        onCancel={() => setConfirmDeleteOpen(false)}
        onConfirm={() => deleteTargetMutation.mutate()}
      />
    </div>
  )
}
