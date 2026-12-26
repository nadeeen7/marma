import { useMutation, useQuery } from '@tanstack/react-query'
import { AlertTriangle, ArrowLeft, ArrowRight, Play, ShieldAlert, ShieldCheck } from 'lucide-react'
import { useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'

import { EmptyState } from '@/components/EmptyState'
import { TableSkeleton } from '@/components/Skeleton'
import { useToast } from '@/components/ToastProvider'
import { Button } from '@/components/ui/button'
import { api, type CheckMetadata } from '@/lib/api'
import { cn } from '@/lib/utils'

const STEPS = [
  { num: 1, title: 'Target' },
  { num: 2, title: 'Auth Profiles' },
  { num: 3, title: 'Checks' },
  { num: 4, title: 'Intensity & Review' },
]

export function NewScanPage() {
  const [searchParams] = useSearchParams()
  const navigate = useNavigate()
  const { pushToast } = useToast()

  const [step, setStep] = useState(1)
  const [targetId, setTargetId] = useState(searchParams.get('targetId') ?? '')
  const [selectedProfileIds, setSelectedProfileIds] = useState<string[]>([])
  const [selectedChecks, setSelectedChecks] = useState<string[]>([])
  const [checksInitialized, setChecksInitialized] = useState(false)
  const [allowIntrusive, setAllowIntrusive] = useState(false)
  const [rateLimitRps, setRateLimitRps] = useState(5)
  const [delayMs, setDelayMs] = useState(0)

  const targetsQuery = useQuery({
    queryKey: ['targets'],
    queryFn: () => api.listTargets(),
  })

  const selectedTarget = useMemo(
    () => (targetsQuery.data ?? []).find((t) => t.id === targetId) ?? null,
    [targetsQuery.data, targetId],
  )

  const profilesQuery = useQuery({
    queryKey: ['auth-profiles', targetId],
    queryFn: () => api.listAuthProfiles(targetId),
    enabled: Boolean(targetId),
  })

  const targetEndpointsQuery = useQuery({
    queryKey: ['endpoints', targetId],
    queryFn: () => api.listEndpoints({ target_id: targetId }),
    enabled: Boolean(targetId),
  })

  const hasGraphQLEndpoints = useMemo(
    () => (targetEndpointsQuery.data ?? []).some((ep) => ep.protocol === 'graphql'),
    [targetEndpointsQuery.data],
  )

  const checksQuery = useQuery({
    queryKey: ['checks'],
    queryFn: api.listChecks,
  })

  const settingsQuery = useQuery({
    queryKey: ['app-settings'],
    queryFn: api.getSettings,
  })
  const [rateInitialized, setRateInitialized] = useState(false)
  if (settingsQuery.isSuccess && !rateInitialized) {
    setRateLimitRps(settingsQuery.data.default_rate_limit_rps)
    setRateInitialized(true)
  }

  // Pre-select all non-intrusive checks once metadata loads.
  if (checksQuery.isSuccess && !checksInitialized) {
    setSelectedChecks(
      checksQuery.data
        .filter((c) => !c.intrusive && (hasGraphQLEndpoints || !c.id.startsWith('graphql_')))
        .map((c) => c.id),
    )
    setChecksInitialized(true)
  }

  const visibleChecks = useMemo(
    () =>
      (checksQuery.data ?? []).filter(
        (check) => hasGraphQLEndpoints || !check.id.startsWith('graphql_'),
      ),
    [checksQuery.data, hasGraphQLEndpoints],
  )

  const groupedChecks = useMemo(() => {
    const groups = new Map<string, CheckMetadata[]>()
    for (const check of visibleChecks) {
      const cat = check.owasp || 'General'
      const list = groups.get(cat) ?? []
      list.push(check)
      groups.set(cat, list)
    }
    return Array.from(groups.entries()).sort(([a], [b]) => a.localeCompare(b))
  }, [visibleChecks])

  const hasIntrusiveSelected = useMemo(() => {
    const intrusiveIds = new Set(
      (checksQuery.data ?? []).filter((c) => c.intrusive).map((c) => c.id),
    )
    return selectedChecks.some((id) => intrusiveIds.has(id))
  }, [checksQuery.data, selectedChecks])

  const startScanMutation = useMutation({
    mutationFn: () =>
      api.createScan({
        target_id: targetId,
        checks: selectedChecks,
        auth_profile_ids: selectedProfileIds.length > 0 ? selectedProfileIds : null,
        include_intrusive: allowIntrusive && hasIntrusiveSelected,
        rate_limit_rps: rateLimitRps,
        delay_ms: delayMs,
      }),
    onSuccess: (created) => {
      pushToast({ title: 'Scan started', variant: 'success' })
      void navigate(`/scans/${created.id}`)
    },
  })

  const toggleProfile = (id: string) => {
    setSelectedProfileIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    )
  }

  const toggleCheck = (check: CheckMetadata) => {
    if (check.intrusive && !allowIntrusive) return
    setSelectedChecks((prev) =>
      prev.includes(check.id) ? prev.filter((item) => item !== check.id) : [...prev, check.id],
    )
  }

  const handleToggleAllowIntrusive = (enabled: boolean) => {
    setAllowIntrusive(enabled)
    if (!enabled) {
      const intrusiveIds = new Set(
        (checksQuery.data ?? []).filter((c) => c.intrusive).map((c) => c.id),
      )
      setSelectedChecks((prev) => prev.filter((id) => !intrusiveIds.has(id)))
    }
  }

  const canAdvanceFromStep1 = Boolean(selectedTarget && selectedTarget.authorized_confirmed)
  const canSubmit = canAdvanceFromStep1 && selectedChecks.length > 0 && rateLimitRps > 0

  return (
    <div className="mx-auto max-w-6xl space-y-8">
      <div className="space-y-1">
        <h1 className="text-[28px] leading-tight font-bold tracking-tight">New Scan Wizard</h1>
        <p className="text-sm text-muted-foreground">
          Configure target, auth profiles, OWASP checks, and request rate limits.
        </p>
      </div>

      {/* Stepper */}
      <ol className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        {STEPS.map((item) => {
          const active = step === item.num
          const done = step > item.num
          return (
            <li
              key={item.num}
              className={cn(
                'flex items-center gap-2 rounded-lg border px-3 py-2 text-xs font-medium',
                active && 'border-status-active-border bg-status-active-bg text-status-active',
                done && 'border-status-success-border bg-status-success-bg/50 text-status-success',
                !active && !done && 'border-border bg-card text-muted-foreground',
              )}
            >
              <span className="flex size-5 shrink-0 items-center justify-center rounded-full border border-current text-[11px]">
                {item.num}
              </span>
              <span className="truncate">{item.title}</span>
            </li>
          )
        })}
      </ol>

      <div className="rounded-xl border border-border bg-card p-5 shadow-card">
        {/* Step 1: Target */}
        {step === 1 && (
          <div className="space-y-4">
            <h2 className="text-base font-semibold tracking-tight">Step 1: Select Target</h2>
            {targetsQuery.isPending && <TableSkeleton rows={3} />}
            {targetsQuery.isError && (
              <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
                Failed to load targets: {targetsQuery.error.message}
              </div>
            )}
            {targetsQuery.isSuccess && targetsQuery.data.length === 0 && (
              <EmptyState
                title="No targets found"
                description="Create and authorize a target before starting a scan."
                action={
                  <Link to="/targets">
                    <Button size="sm">Go to Targets</Button>
                  </Link>
                }
              />
            )}
            {targetsQuery.isSuccess && targetsQuery.data.length > 0 && (
              <div className="space-y-2">
                {targetsQuery.data.map((t) => {
                  const chosen = targetId === t.id
                  return (
                    <button
                      key={t.id}
                      type="button"
                      onClick={() => {
                        setTargetId(t.id)
                        setSelectedProfileIds([])
                      }}
                      className={cn(
                        'flex w-full items-center justify-between gap-3 rounded-lg border p-3.5 text-left transition-colors',
                        chosen
                          ? 'border-status-active bg-status-active-bg/30'
                          : 'border-border bg-background/50 hover:bg-muted/40',
                      )}
                    >
                      <div className="min-w-0">
                        <p className="text-sm font-medium">{t.name}</p>
                        <p className="truncate font-mono text-xs text-muted-foreground">
                          {t.base_url}
                        </p>
                      </div>
                      {t.authorized_confirmed ? (
                        <span className="inline-flex shrink-0 items-center gap-1 rounded-md border border-status-success-border bg-status-success-bg px-2 py-0.5 text-xs font-medium text-status-success">
                          <ShieldCheck className="size-3.5" />
                          Authorized
                        </span>
                      ) : (
                        <span className="inline-flex shrink-0 items-center gap-1 rounded-md border border-status-warning-border bg-status-warning-bg px-2 py-0.5 text-xs font-medium text-status-warning">
                          <ShieldAlert className="size-3.5" />
                          Not authorized
                        </span>
                      )}
                    </button>
                  )
                })}
              </div>
            )}

            {selectedTarget && !selectedTarget.authorized_confirmed && (
              <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-status-danger-border bg-status-danger-bg/60 p-4">
                <div className="flex items-start gap-2.5 text-sm text-status-danger">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0" />
                  <div>
                    <p className="font-semibold">Target is not authorized for scanning</p>
                    <p className="text-xs text-foreground/80">
                      Confirm written permission on the target page before launching a scan.
                    </p>
                  </div>
                </div>
                <Link to={`/targets/${selectedTarget.id}`}>
                  <Button size="sm" variant="outline">
                    Authorize target
                  </Button>
                </Link>
              </div>
            )}
          </div>
        )}

        {/* Step 2: Auth Profiles */}
        {step === 2 && (
          <div className="space-y-4">
            <div>
              <h2 className="text-base font-semibold tracking-tight">
                Step 2: Select Auth Profiles
              </h2>
              <p className="text-sm text-muted-foreground">
                Select profiles to pass into checks (e.g. pick 2 profiles for BOLA testing). Leaving
                all unchecked runs with no credentials.
              </p>
            </div>

            {profilesQuery.isPending && <TableSkeleton rows={2} />}
            {profilesQuery.isError && (
              <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
                Failed to load auth profiles: {profilesQuery.error.message}
              </div>
            )}
            {profilesQuery.isSuccess && profilesQuery.data.length === 0 && (
              <EmptyState
                title="No auth profiles configured"
                description="You can proceed without credentials or add auth profiles on the target page."
                action={
                  <Link to={`/targets/${targetId}`}>
                    <Button size="sm" variant="outline">
                      Manage target profiles
                    </Button>
                  </Link>
                }
              />
            )}
            {profilesQuery.isSuccess && profilesQuery.data.length > 0 && (
              <div className="space-y-2">
                {profilesQuery.data.map((profile) => {
                  const checked = selectedProfileIds.includes(profile.id)
                  return (
                    <label
                      key={profile.id}
                      className={cn(
                        'flex cursor-pointer items-center justify-between gap-3 rounded-lg border p-3.5',
                        checked
                          ? 'border-status-active bg-status-active-bg/30'
                          : 'border-border bg-background/50 hover:bg-muted/40',
                      )}
                    >
                      <div className="flex items-center gap-3">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleProfile(profile.id)}
                          className="size-4 rounded border-input accent-primary"
                        />
                        <div>
                          <p className="text-sm font-medium">{profile.label}</p>
                          <p className="font-mono text-xs text-muted-foreground">
                            {profile.type.toUpperCase()} &middot; role: {profile.role_hint}
                            {profile.secret_hint ? ` · ${profile.secret_hint}` : ''}
                          </p>
                        </div>
                      </div>
                    </label>
                  )
                })}
              </div>
            )}
          </div>
        )}

        {/* Step 3: Checks grouped by OWASP */}
        {step === 3 && (
          <div className="space-y-5">
            <div>
              <h2 className="text-base font-semibold tracking-tight">
                Step 3: Select Security Checks
              </h2>
              <p className="text-sm text-muted-foreground">
                Checks are grouped by OWASP category. Intrusive checks are off by default.
              </p>
            </div>

            <label className="flex cursor-pointer items-start gap-3 rounded-lg border border-status-warning-border bg-status-warning-bg/40 p-3.5">
              <input
                type="checkbox"
                checked={allowIntrusive}
                onChange={(e) => handleToggleAllowIntrusive(e.target.checked)}
                className="mt-0.5 size-4 rounded border-input accent-primary"
              />
              <div>
                <p className="text-sm font-semibold text-status-warning">
                  Enable intrusive checks (explicit opt-in)
                </p>
                <p className="text-xs text-muted-foreground">
                  Allows selecting burst/write checks (such as rate-limit testing). Only enable for
                  targets you explicitly own or have permission to stress test.
                </p>
              </div>
            </label>

            {checksQuery.isPending && <TableSkeleton rows={4} />}
            {checksQuery.isError && (
              <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
                Failed to load checks: {checksQuery.error.message}
              </div>
            )}

            {checksQuery.isSuccess && (
              <div className="space-y-4">
                {groupedChecks.map(([category, checks]) => (
                  <div key={category} className="space-y-2">
                    <h3 className="text-xs font-semibold tracking-wide text-muted-foreground uppercase">
                      {category}
                    </h3>
                    <div className="space-y-2">
                      {checks.map((check) => {
                        const checked = selectedChecks.includes(check.id)
                        const disabled = check.intrusive && !allowIntrusive
                        return (
                          <label
                            key={check.id}
                            className={cn(
                              'flex items-start gap-3 rounded-lg border p-3.5',
                              disabled && 'cursor-not-allowed opacity-60',
                              !disabled && 'cursor-pointer',
                              checked && !disabled
                                ? 'border-status-active bg-status-active-bg/30'
                                : 'border-border bg-background/50',
                            )}
                          >
                            <input
                              type="checkbox"
                              checked={checked}
                              disabled={disabled}
                              onChange={() => toggleCheck(check)}
                              className="mt-0.5 size-4 rounded border-input accent-primary"
                            />
                            <div className="min-w-0 flex-1 space-y-1">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="text-sm font-medium">{check.name}</span>
                                <span className="rounded border border-border bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                                  {check.owasp}
                                </span>
                                {check.intrusive && (
                                  <span className="inline-flex items-center gap-1 rounded border border-severity-high-border bg-severity-high-bg px-1.5 py-0.5 text-[11px] font-medium text-severity-high">
                                    <AlertTriangle className="size-3" />
                                    Intrusive
                                  </span>
                                )}
                              </div>
                              <p className="text-xs text-muted-foreground">{check.description}</p>
                              {check.requires.length > 0 && (
                                <p className="font-mono text-[11px] text-muted-foreground">
                                  Requires: {check.requires.join(', ')}
                                </p>
                              )}
                            </div>
                          </label>
                        )
                      })}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* Step 4: Intensity & Review */}
        {step === 4 && (
          <div className="space-y-6">
            <div>
              <h2 className="text-base font-semibold tracking-tight">
                Step 4: Intensity &amp; Review
              </h2>
              <p className="text-sm text-muted-foreground">
                Set rate limits and confirm your configuration before starting the scan.
              </p>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="scan-rps"
                  className="mb-1 block text-xs font-medium text-muted-foreground"
                >
                  Max requests / second
                </label>
                <input
                  id="scan-rps"
                  type="number"
                  min={0.5}
                  max={100}
                  step={0.5}
                  value={rateLimitRps}
                  onChange={(e) => setRateLimitRps(Number(e.target.value) || 1)}
                  className="h-9 w-full rounded-lg border border-input bg-background px-3 font-mono text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
                />
              </div>
              <div>
                <label
                  htmlFor="scan-delay"
                  className="mb-1 block text-xs font-medium text-muted-foreground"
                >
                  Extra delay between requests (ms)
                </label>
                <input
                  id="scan-delay"
                  type="number"
                  min={0}
                  max={10000}
                  step={50}
                  value={delayMs}
                  onChange={(e) => setDelayMs(Math.max(0, Number(e.target.value) || 0))}
                  className="h-9 w-full rounded-lg border border-input bg-background px-3 font-mono text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
                />
              </div>
            </div>

            <dl className="grid gap-3 rounded-lg border border-border bg-muted/20 p-4 text-sm sm:grid-cols-2">
              <div>
                <dt className="text-xs text-muted-foreground">Target</dt>
                <dd className="font-medium">{selectedTarget?.name ?? 'None'}</dd>
                <dd className="font-mono text-xs text-muted-foreground">
                  {selectedTarget?.base_url}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-muted-foreground">Auth profiles</dt>
                <dd className="font-medium">
                  {selectedProfileIds.length > 0
                    ? `${selectedProfileIds.length} selected`
                    : 'Anonymous (none)'}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-muted-foreground">Checks selected</dt>
                <dd className="font-medium">{selectedChecks.length}</dd>
                <dd className="font-mono text-xs text-muted-foreground">
                  {selectedChecks.join(', ') || 'None'}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-muted-foreground">Intrusive checks</dt>
                <dd className="font-medium">
                  {allowIntrusive && hasIntrusiveSelected ? 'Enabled' : 'Disabled'}
                </dd>
              </div>
            </dl>
          </div>
        )}

        {/* Wizard Footer */}
        <div className="mt-6 flex items-center justify-between border-t border-border pt-4">
          <Button
            type="button"
            variant="outline"
            disabled={step === 1}
            onClick={() => setStep((s) => Math.max(1, s - 1))}
          >
            <ArrowLeft className="size-4" />
            <span>Back</span>
          </Button>

          {step < 4 ? (
            <Button
              type="button"
              disabled={
                (step === 1 && !canAdvanceFromStep1) || (step === 3 && selectedChecks.length === 0)
              }
              onClick={() => setStep((s) => Math.min(4, s + 1))}
            >
              <span>Next</span>
              <ArrowRight className="size-4" />
            </Button>
          ) : (
            <Button
              type="button"
              disabled={!canSubmit || startScanMutation.isPending}
              onClick={() => startScanMutation.mutate()}
            >
              <Play className="size-4" />
              <span>{startScanMutation.isPending ? 'Starting...' : 'Start scan'}</span>
            </Button>
          )}
        </div>
      </div>
    </div>
  )
}
