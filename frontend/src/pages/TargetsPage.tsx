import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ArrowRight, Crosshair, FolderPlus, Plus } from 'lucide-react'
import { useMemo, useState, type FormEvent } from 'react'
import { Link, useNavigate } from 'react-router-dom'

import { DataTable, type DataTableColumn } from '@/components/DataTable'
import { EmptyState } from '@/components/EmptyState'
import { HostTagInput } from '@/components/HostTagInput'
import { TableSkeleton } from '@/components/Skeleton'
import { StatusBadge } from '@/components/StatusBadge'
import { useToast } from '@/components/ToastProvider'
import { Button } from '@/components/ui/button'
import { api, type TargetRead } from '@/lib/api'

export function TargetsPage() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const { pushToast } = useToast()

  const [selectedProjectId, setSelectedProjectId] = useState<string>('')
  const [newProjectName, setNewProjectName] = useState('')
  const [showNewProject, setShowNewProject] = useState(false)

  const [name, setName] = useState('')
  const [baseUrl, setBaseUrl] = useState('')
  const [allowedHosts, setAllowedHosts] = useState<string[]>([])
  const [projectId, setProjectId] = useState<string>('')

  const projectsQuery = useQuery({
    queryKey: ['projects'],
    queryFn: api.listProjects,
  })

  const targetsQuery = useQuery({
    queryKey: ['targets', selectedProjectId],
    queryFn: () => api.listTargets(selectedProjectId || undefined),
  })

  const activeProjectId = projectId || selectedProjectId || projectsQuery.data?.[0]?.id || ''

  const createProjectMutation = useMutation({
    mutationFn: () => api.createProject({ name: newProjectName.trim() }),
    onSuccess: (created) => {
      setNewProjectName('')
      setShowNewProject(false)
      setProjectId(created.id)
      void queryClient.invalidateQueries({ queryKey: ['projects'] })
      pushToast({ title: 'Project created', description: created.name, variant: 'success' })
    },
  })

  const createTargetMutation = useMutation({
    mutationFn: () =>
      api.createTarget({
        project_id: activeProjectId,
        name: name.trim(),
        base_url: baseUrl.trim(),
        allowed_hosts: allowedHosts,
      }),
    onSuccess: (created) => {
      setName('')
      setBaseUrl('')
      setAllowedHosts([])
      void queryClient.invalidateQueries({ queryKey: ['targets'] })
      pushToast({ title: 'Target created', description: created.name, variant: 'success' })
      void navigate(`/targets/${created.id}`)
    },
  })

  const projectNames = useMemo(() => {
    const map = new Map<string, string>()
    for (const p of projectsQuery.data ?? []) {
      map.set(p.id, p.name)
    }
    return map
  }, [projectsQuery.data])

  const columns: DataTableColumn<TargetRead>[] = useMemo(
    () => [
      {
        id: 'name',
        header: 'Target',
        accessor: (t) => t.name,
        cell: (t) => (
          <div
            className={
              t.authorized_confirmed
                ? 'border-l-2 border-l-status-success pl-2.5'
                : 'border-l-2 border-l-status-warning pl-2.5'
            }
          >
            <Link
              to={`/targets/${t.id}`}
              className="font-medium text-foreground hover:text-primary hover:underline"
            >
              {t.name}
            </Link>
          </div>
        ),
        sortable: true,
      },
      {
        id: 'project',
        header: 'Project',
        accessor: (t) => projectNames.get(t.project_id) ?? 'Unknown',
        sortable: true,
      },
      {
        id: 'base_url',
        header: 'Base URL',
        accessor: (t) => t.base_url,
        cell: (t) => <span className="font-mono text-xs">{t.base_url}</span>,
        sortable: true,
      },
      {
        id: 'authorized',
        header: 'Authorization',
        accessor: (t) => (t.authorized_confirmed ? 'authorized' : 'pending'),
        cell: (t) => (
          <StatusBadge
            status={t.authorized_confirmed ? 'passed' : 'skipped'}
            label={t.authorized_confirmed ? 'Authorized' : 'Pending'}
          />
        ),
        sortable: true,
      },
      {
        id: 'actions',
        header: '',
        accessor: () => '',
        cell: (t) => (
          <div className="flex justify-end">
            <Link
              to={`/targets/${t.id}`}
              className="inline-flex items-center gap-1 text-xs font-medium text-status-active hover:underline"
            >
              <span>Manage</span>
              <ArrowRight className="size-3.5" />
            </Link>
          </div>
        ),
      },
    ],
    [projectNames],
  )

  const handleCreateTarget = (event: FormEvent) => {
    event.preventDefault()
    if (!activeProjectId || !name.trim() || !baseUrl.trim()) return
    createTargetMutation.mutate()
  }

  return (
    <div className="mx-auto max-w-6xl space-y-8">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-[28px] leading-tight font-bold tracking-tight">Targets</h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Register APIs, confirm written authorization, import specs, and manage auth profiles.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <select
            aria-label="Filter targets by project"
            value={selectedProjectId}
            onChange={(e) => setSelectedProjectId(e.target.value)}
            className="h-9 rounded-lg border border-input bg-background px-3 text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
          >
            <option value="">All projects</option>
            {(projectsQuery.data ?? []).map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>

          <Button
            type="button"
            variant="outline"
            size="sm"
            onClick={() => setShowNewProject((prev) => !prev)}
          >
            <FolderPlus className="size-4" strokeWidth={1.75} />
            <span>New project</span>
          </Button>
        </div>
      </div>

      {showNewProject && (
        <form
          onSubmit={(e) => {
            e.preventDefault()
            if (newProjectName.trim()) createProjectMutation.mutate()
          }}
          className="flex flex-wrap items-end gap-3 rounded-xl border border-border bg-card p-4"
        >
          <div className="min-w-64 flex-1">
            <label
              htmlFor="new-project-name"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Project name
            </label>
            <input
              id="new-project-name"
              type="text"
              required
              value={newProjectName}
              onChange={(e) => setNewProjectName(e.target.value)}
              placeholder="e.g. Payments API Assessment"
              className="h-9 w-full rounded-lg border border-input bg-background px-3 text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
            />
          </div>
          <Button type="submit" size="sm" disabled={createProjectMutation.isPending}>
            Create project
          </Button>
        </form>
      )}

      {/* Targets List (primary focus, above Add Target) */}
      <section className="space-y-4 rounded-[10px] border border-border bg-card p-6 shadow-card">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold tracking-[0.2px]">Registered Targets</h2>
            <p className="text-xs text-muted-foreground">
              Left border indicates authorization readiness (green = authorized, amber = pending).
            </p>
          </div>
        </div>
        {targetsQuery.isPending && <TableSkeleton rows={4} />}
        {targetsQuery.isError && (
          <div className="rounded-lg border border-status-danger-border bg-status-danger-bg p-4 text-sm text-status-danger">
            Failed to load targets: {targetsQuery.error.message}
          </div>
        )}
        {targetsQuery.isSuccess && targetsQuery.data.length === 0 && (
          <EmptyState
            icon={Crosshair}
            title="No targets registered yet"
            description="Use the form below to add an API target inside a project."
          />
        )}
        {targetsQuery.isSuccess && targetsQuery.data.length > 0 && (
          <DataTable
            data={targetsQuery.data}
            columns={columns}
            getRowKey={(t) => t.id}
            searchPlaceholder="Filter targets..."
          />
        )}
      </section>

      {/* Create Target Form (recessed surface-2 utility panel below table) */}
      <form
        onSubmit={handleCreateTarget}
        className="space-y-4 rounded-[10px] border border-border bg-surface-elevated p-6 shadow-card"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold tracking-[0.2px] text-foreground">Add Target</h2>
            <p className="text-xs text-muted-foreground">
              Leave allowed hosts empty to default automatically to the hostname in Base URL.
            </p>
          </div>
        </div>

        <div className="grid gap-4 md:grid-cols-3">
          <div>
            <label
              htmlFor="target-project"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Project
            </label>
            <select
              id="target-project"
              required
              value={activeProjectId}
              onChange={(e) => setProjectId(e.target.value)}
              className="h-9 w-full rounded-lg border border-input bg-card px-2.5 text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
            >
              {(projectsQuery.data ?? []).length === 0 && (
                <option value="">Create a project first</option>
              )}
              {(projectsQuery.data ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="target-name"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Name
            </label>
            <input
              id="target-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Local Demo API"
              className="h-9 w-full rounded-lg border border-input bg-card px-3 text-sm focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
            />
          </div>

          <div>
            <label
              htmlFor="target-base-url"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Base URL
            </label>
            <input
              id="target-base-url"
              type="url"
              required
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder="http://localhost:8080"
              className="h-9 w-full rounded-lg border border-input bg-card px-3 font-mono text-[13px] focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
            />
          </div>
        </div>

        <div>
          <label
            htmlFor="target-allowed-hosts"
            className="mb-1 block text-xs font-medium text-muted-foreground"
          >
            Allowed hosts (scope lock)
          </label>
          <HostTagInput id="target-allowed-hosts" value={allowedHosts} onChange={setAllowedHosts} />
        </div>

        <div className="flex justify-end">
          <Button
            type="submit"
            disabled={
              createTargetMutation.isPending || !activeProjectId || !name.trim() || !baseUrl.trim()
            }
          >
            <Plus strokeWidth={1.75} />
            <span>{createTargetMutation.isPending ? 'Creating...' : 'Create target'}</span>
          </Button>
        </div>
      </form>
    </div>
  )
}
