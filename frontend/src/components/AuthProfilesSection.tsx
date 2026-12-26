import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2, KeyRound, Plus, Trash2, XCircle, Zap } from 'lucide-react'
import { useState, type FormEvent } from 'react'

import { ConfirmDialog } from '@/components/ConfirmDialog'
import { EmptyState } from '@/components/EmptyState'
import { TableSkeleton } from '@/components/Skeleton'
import { useToast } from '@/components/ToastProvider'
import { Button } from '@/components/ui/button'
import {
  api,
  type AuthProfileRead,
  type AuthProfileTestResponse,
  type AuthType,
  type RoleHint,
} from '@/lib/api'

const AUTH_TYPES: Array<{ value: AuthType; label: string }> = [
  { value: 'bearer', label: 'Bearer Token' },
  { value: 'jwt', label: 'JWT' },
  { value: 'api_key', label: 'API Key' },
  { value: 'basic', label: 'Basic Auth' },
  { value: 'custom_header', label: 'Custom Header' },
  { value: 'none', label: 'None (Anonymous)' },
]

const ROLE_HINTS: Array<{ value: RoleHint; label: string }> = [
  { value: 'user', label: 'User' },
  { value: 'admin', label: 'Admin' },
  { value: 'none', label: 'None' },
]

interface AuthProfilesSectionProps {
  targetId: string
}

export function AuthProfilesSection({ targetId }: AuthProfilesSectionProps) {
  const queryClient = useQueryClient()
  const { pushToast } = useToast()

  const [label, setLabel] = useState('')
  const [type, setType] = useState<AuthType>('bearer')
  const [headerName, setHeaderName] = useState('')
  const [secret, setSecret] = useState('')
  const [roleHint, setRoleHint] = useState<RoleHint>('user')
  const [deleteTarget, setDeleteTarget] = useState<AuthProfileRead | null>(null)
  const [testResults, setTestResults] = useState<Record<string, AuthProfileTestResponse>>({})

  const profilesQuery = useQuery({
    queryKey: ['auth-profiles', targetId],
    queryFn: () => api.listAuthProfiles(targetId),
  })

  const createMutation = useMutation({
    mutationFn: () =>
      api.createAuthProfile(targetId, {
        label: label.trim(),
        type,
        header_name: headerName.trim() || null,
        secret: type === 'none' ? null : secret || null,
        role_hint: roleHint,
      }),
    onSuccess: () => {
      setLabel('')
      setHeaderName('')
      setSecret('')
      void queryClient.invalidateQueries({ queryKey: ['auth-profiles', targetId] })
      pushToast({ title: 'Auth profile added', variant: 'success' })
    },
  })

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.deleteAuthProfile(id),
    onSuccess: () => {
      setDeleteTarget(null)
      void queryClient.invalidateQueries({ queryKey: ['auth-profiles', targetId] })
      pushToast({ title: 'Auth profile deleted', variant: 'success' })
    },
  })

  const testMutation = useMutation({
    mutationFn: (id: string) => api.testAuthProfile(id),
    onSuccess: (result) => {
      setTestResults((prev) => ({ ...prev, [result.profile_id]: result }))
      pushToast({
        title: result.authenticated_likely
          ? 'Credential looks valid'
          : 'Credential test did not look authenticated',
        description:
          result.status_code != null
            ? `HTTP ${result.status_code} (${result.response_time_ms ?? 0} ms)`
            : (result.error ?? 'Request failed'),
        variant: result.authenticated_likely ? 'success' : 'error',
      })
    },
  })

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault()
    if (!label.trim()) return
    createMutation.mutate()
  }

  const showHeaderField = type === 'api_key' || type === 'custom_header'

  return (
    <section className="space-y-4 rounded-xl border border-border bg-card p-6">
      <div>
        <h2 className="text-lg font-semibold">Auth Profiles</h2>
        <p className="mt-0.5 text-sm text-muted-foreground">
          Secrets are encrypted at rest with Fernet and only masked hints are displayed here.
        </p>
      </div>

      <form
        onSubmit={handleSubmit}
        className="grid gap-3 rounded-lg border border-border bg-muted/20 p-4 md:grid-cols-12"
      >
        <div className="md:col-span-3">
          <label
            htmlFor="ap-label"
            className="mb-1 block text-xs font-medium text-muted-foreground"
          >
            Label
          </label>
          <input
            id="ap-label"
            type="text"
            required
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="User A"
            className="h-9 w-full rounded-lg border border-input bg-background px-3 text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
          />
        </div>

        <div className="md:col-span-2">
          <label htmlFor="ap-type" className="mb-1 block text-xs font-medium text-muted-foreground">
            Type
          </label>
          <select
            id="ap-type"
            value={type}
            onChange={(e) => setType(e.target.value as AuthType)}
            className="h-9 w-full rounded-lg border border-input bg-background px-2.5 text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
          >
            {AUTH_TYPES.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div className="md:col-span-2">
          <label htmlFor="ap-role" className="mb-1 block text-xs font-medium text-muted-foreground">
            Role hint
          </label>
          <select
            id="ap-role"
            value={roleHint}
            onChange={(e) => setRoleHint(e.target.value as RoleHint)}
            className="h-9 w-full rounded-lg border border-input bg-background px-2.5 text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
          >
            {ROLE_HINTS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        {showHeaderField && (
          <div className="md:col-span-2">
            <label
              htmlFor="ap-header"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Header name
            </label>
            <input
              id="ap-header"
              type="text"
              value={headerName}
              onChange={(e) => setHeaderName(e.target.value)}
              placeholder="X-API-Key"
              className="h-9 w-full rounded-lg border border-input bg-background px-3 text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
            />
          </div>
        )}

        <div className={showHeaderField ? 'md:col-span-3' : 'md:col-span-5'}>
          <label
            htmlFor="ap-secret"
            className="mb-1 block text-xs font-medium text-muted-foreground"
          >
            Secret / token
          </label>
          <input
            id="ap-secret"
            type="password"
            autoComplete="off"
            disabled={type === 'none'}
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
            placeholder={type === 'none' ? 'Not required' : 'Paste token or API key'}
            className="h-9 w-full rounded-lg border border-input bg-background px-3 text-sm disabled:opacity-50 focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
          />
        </div>

        <div className="flex items-end md:col-span-12">
          <Button type="submit" size="sm" disabled={createMutation.isPending || !label.trim()}>
            <Plus className="size-4" />
            <span>{createMutation.isPending ? 'Adding...' : 'Add profile'}</span>
          </Button>
        </div>
      </form>

      {profilesQuery.isPending && <TableSkeleton rows={2} />}

      {profilesQuery.isError && (
        <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
          Failed to load auth profiles: {profilesQuery.error.message}
        </div>
      )}

      {profilesQuery.isSuccess && profilesQuery.data.length === 0 && (
        <EmptyState
          icon={KeyRound}
          title="No auth profiles yet"
          description="Add credentials (e.g. User A, User B, Admin) to enable authenticated checks like BOLA and JWT testing."
        />
      )}

      {profilesQuery.isSuccess && profilesQuery.data.length > 0 && (
        <div className="space-y-2">
          {profilesQuery.data.map((profile) => {
            const testResult = testResults[profile.id]
            const isTesting = testMutation.isPending && testMutation.variables === profile.id
            return (
              <div
                key={profile.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-background/60 p-3.5"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-medium">{profile.label}</span>
                    <span className="rounded-md border border-border bg-muted px-1.5 py-0.5 font-mono text-[11px] uppercase">
                      {profile.type}
                    </span>
                    <span className="rounded-md border border-border bg-muted/50 px-1.5 py-0.5 text-[11px] text-muted-foreground">
                      role: {profile.role_hint}
                    </span>
                  </div>
                  <div className="font-mono text-xs text-muted-foreground">
                    Secret:{' '}
                    {profile.has_secret ? (profile.secret_hint ?? '••••') : <span>none</span>}
                    {profile.header_name && <span> &middot; Header: {profile.header_name}</span>}
                  </div>
                  {testResult && (
                    <div
                      className={
                        testResult.authenticated_likely
                          ? 'flex items-center gap-1.5 text-xs text-status-success'
                          : 'flex items-center gap-1.5 text-xs text-status-danger'
                      }
                    >
                      {testResult.authenticated_likely ? (
                        <CheckCircle2 className="size-3.5 shrink-0" />
                      ) : (
                        <XCircle className="size-3.5 shrink-0" />
                      )}
                      <span>
                        {testResult.authenticated_likely
                          ? 'Authenticated likely'
                          : 'Auth check failed'}
                        {testResult.status_code != null ? ` — HTTP ${testResult.status_code}` : ''}
                        {testResult.response_time_ms != null
                          ? ` (${testResult.response_time_ms} ms)`
                          : ''}
                        {testResult.error ? ` — ${testResult.error}` : ''}
                      </span>
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-2">
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={isTesting}
                    onClick={() => testMutation.mutate(profile.id)}
                  >
                    <Zap className="size-3.5" />
                    <span>{isTesting ? 'Testing...' : 'Test credential'}</span>
                  </Button>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={`Delete ${profile.label}`}
                    onClick={() => setDeleteTarget(profile)}
                  >
                    <Trash2 className="size-4 text-status-danger" />
                  </Button>
                </div>
              </div>
            )
          })}
        </div>
      )}

      <ConfirmDialog
        open={deleteTarget !== null}
        title="Delete auth profile?"
        description={`Remove "${deleteTarget?.label ?? ''}" from this target? This action cannot be undone.`}
        confirmLabel="Delete profile"
        destructive
        onCancel={() => setDeleteTarget(null)}
        onConfirm={() => {
          if (deleteTarget) {
            deleteMutation.mutate(deleteTarget.id)
          }
        }}
      />
    </section>
  )
}
