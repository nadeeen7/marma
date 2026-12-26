import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { AlertTriangle, Save, Trash2 } from 'lucide-react'
import { useState, type FormEvent } from 'react'

import { Skeleton } from '@/components/Skeleton'
import { useTheme, type Theme } from '@/components/ThemeProvider'
import { useToast } from '@/components/ToastProvider'
import { Button } from '@/components/ui/button'
import { api } from '@/lib/api'

export function SettingsPage() {
  const queryClient = useQueryClient()
  const { theme, setTheme } = useTheme()
  const { pushToast } = useToast()

  const [rateLimitDraft, setRateLimitDraft] = useState<number | null>(null)
  const [themeDraft, setThemeDraft] = useState<Theme | null>(null)
  const [purgeTargetId, setPurgeTargetId] = useState('')
  const [confirmName, setConfirmName] = useState('')

  const settingsQuery = useQuery({
    queryKey: ['app-settings'],
    queryFn: api.getSettings,
  })

  const targetsQuery = useQuery({
    queryKey: ['targets'],
    queryFn: () => api.listTargets(),
  })

  const rateLimit = rateLimitDraft ?? settingsQuery.data?.default_rate_limit_rps ?? 5
  const selectedTheme = themeDraft ?? settingsQuery.data?.theme ?? theme

  const saveMutation = useMutation({
    mutationFn: () =>
      api.updateSettings({
        default_rate_limit_rps: rateLimit,
        theme: selectedTheme,
      }),
    onSuccess: (saved) => {
      setRateLimitDraft(saved.default_rate_limit_rps)
      setThemeDraft(saved.theme)
      setTheme(saved.theme)
      void queryClient.invalidateQueries({ queryKey: ['app-settings'] })
      pushToast({ title: 'Settings saved', variant: 'success' })
    },
  })

  const activePurgeTargetId = purgeTargetId || targetsQuery.data?.[0]?.id || ''
  const selectedPurgeTarget = (targetsQuery.data ?? []).find((t) => t.id === activePurgeTargetId)
  const nameMatches =
    Boolean(selectedPurgeTarget) && confirmName.trim() === selectedPurgeTarget?.name.trim()

  const purgeMutation = useMutation({
    mutationFn: () =>
      api.purgeTargetScans({
        target_id: activePurgeTargetId,
        confirm_target_name: confirmName.trim(),
      }),
    onSuccess: (res) => {
      setConfirmName('')
      void queryClient.invalidateQueries({ queryKey: ['scans'] })
      void queryClient.invalidateQueries({ queryKey: ['findings'] })
      void queryClient.invalidateQueries({ queryKey: ['reports'] })
      pushToast({
        title: `Deleted ${res.scans_deleted} scan(s)`,
        description: `All scan data for "${res.target_name}" was purged.`,
        variant: 'success',
      })
    },
  })

  const handleSave = (event: FormEvent) => {
    event.preventDefault()
    saveMutation.mutate()
  }

  const handlePurge = (event: FormEvent) => {
    event.preventDefault()
    if (!nameMatches) return
    purgeMutation.mutate()
  }

  return (
    <div className="mx-auto max-w-6xl space-y-8">
      <div>
        <h1 className="text-[28px] leading-tight font-bold tracking-tight">Settings</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Configure default scan rate limits, UI theme preference, and scan data cleanup.
        </p>
      </div>

      {/* Card 1: Scan Defaults & Appearance */}
      <form
        onSubmit={handleSave}
        className="space-y-6 rounded-[10px] border border-border bg-card p-6 shadow-card"
      >
        <div>
          <h2 className="text-base font-semibold tracking-[0.2px]">Appearance &amp; Defaults</h2>
          <p className="mt-1 text-xs text-muted-foreground">
            Global rate-limiting ceiling and persisted workspace theme preference.
          </p>
        </div>

        {settingsQuery.isPending ? (
          <Skeleton className="h-16 w-full" />
        ) : (
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label
                htmlFor="set-rps"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Default max requests / second
              </label>
              <input
                id="set-rps"
                type="number"
                min={0.5}
                max={100}
                step={0.5}
                value={rateLimit}
                onChange={(e) => setRateLimitDraft(Number(e.target.value) || 1)}
                className="h-9 w-full rounded-lg border border-input bg-background px-3 font-mono text-[13px] focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
              />
            </div>

            <div>
              <label
                htmlFor="set-theme"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Default Theme
              </label>
              <select
                id="set-theme"
                value={selectedTheme}
                onChange={(e) => setThemeDraft(e.target.value as Theme)}
                className="h-9 w-full rounded-lg border border-input bg-background px-2.5 text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
              >
                <option value="dark">Dark (default)</option>
                <option value="light">Light</option>
              </select>
            </div>
          </div>
        )}

        <div>
          <Button type="submit" disabled={saveMutation.isPending}>
            <Save strokeWidth={1.75} />
            <span>{saveMutation.isPending ? 'Saving...' : 'Save preferences'}</span>
          </Button>
        </div>
      </form>

      {/* Card 2: AI Provider Info */}
      <section className="space-y-2 rounded-[10px] border border-border bg-card p-6 shadow-card">
        <h2 className="text-base font-semibold tracking-[0.2px]">AI Provider</h2>
        <p className="text-sm text-muted-foreground">
          AI explanations and fix patches run post-detection only and are configured via backend
          environment variables (<code className="text-foreground">AI_PROVIDER</code>,{' '}
          <code className="text-foreground">OLLAMA_BASE_URL</code>). Local Ollama is used by
          default; redacted evidence is always enforced.
        </p>
      </section>

      {/* Card 3: Data Management */}
      <form
        onSubmit={handlePurge}
        className="space-y-4 rounded-[10px] border border-border bg-card p-6 shadow-card"
      >
        <div className="flex items-start gap-3">
          <AlertTriangle
            className="mt-0.5 size-4 shrink-0 text-severity-critical"
            strokeWidth={1.75}
          />
          <div>
            <h2 className="text-base font-semibold tracking-[0.2px]">
              Data Management &mdash; Delete all scan data
            </h2>
            <p className="mt-0.5 text-xs text-muted-foreground">
              Permanently deletes all scans, check results, findings, evidence, HTTP logs, and
              report records for the selected target. Target configuration and auth profiles are
              preserved.
            </p>
          </div>
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label
              htmlFor="purge-target"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Target
            </label>
            <select
              id="purge-target"
              value={activePurgeTargetId}
              onChange={(e) => {
                setPurgeTargetId(e.target.value)
                setConfirmName('')
              }}
              className="h-9 w-full rounded-lg border border-input bg-background px-2.5 text-sm"
            >
              {(targetsQuery.data ?? []).length === 0 && (
                <option value="">No targets available</option>
              )}
              {(targetsQuery.data ?? []).map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="purge-confirm"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Type target name to confirm (
              <span className="font-mono text-foreground">{selectedPurgeTarget?.name ?? '—'}</span>)
            </label>
            <input
              id="purge-confirm"
              type="text"
              value={confirmName}
              onChange={(e) => setConfirmName(e.target.value)}
              placeholder={selectedPurgeTarget?.name ?? 'Target name'}
              className="h-9 w-full rounded-lg border border-input bg-background px-3 text-sm"
            />
          </div>
        </div>

        <Button
          type="submit"
          variant="destructive"
          size="sm"
          disabled={!nameMatches || purgeMutation.isPending}
        >
          <Trash2 className="size-4" />
          <span>{purgeMutation.isPending ? 'Deleting...' : 'Delete all scan data'}</span>
        </Button>
      </form>
    </div>
  )
}
