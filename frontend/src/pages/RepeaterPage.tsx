import { useMutation, useQuery } from '@tanstack/react-query'
import { BookmarkPlus, History, Send } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'

import { HttpViewer } from '@/components/HttpViewer'
import { useToast } from '@/components/ToastProvider'
import { Button } from '@/components/ui/button'
import { api, type HttpResponseSummary } from '@/lib/api'

interface RepeaterHistoryItem {
  id: string
  method: string
  url: string
  headersText: string
  body: string
  status: number | null
  timeMs: number | null
}

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']

function parseHeadersText(text: string): Record<string, string> {
  const headers: Record<string, string> = {}
  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim()
    if (!line) continue
    const idx = line.indexOf(':')
    if (idx === -1) continue
    const key = line.slice(0, idx).trim()
    const val = line.slice(idx + 1).trim()
    if (key) {
      headers[key] = val
    }
  }
  return headers
}

export function RepeaterPage() {
  const [searchParams] = useSearchParams()
  const { pushToast } = useToast()

  const initialScanId = searchParams.get('scanId') ?? ''
  const initialFindingId = searchParams.get('findingId') ?? ''

  const [targetId, setTargetId] = useState(searchParams.get('targetId') ?? '')
  const [scanId, setScanId] = useState(initialScanId)
  const [method, setMethod] = useState(searchParams.get('method') ?? 'GET')
  const [urlOverride, setUrlOverride] = useState<string | null>(searchParams.get('url'))
  const [headersText, setHeadersText] = useState('Accept: application/json')
  const [body, setBody] = useState(searchParams.get('body') ?? '')
  const [authProfileOverride, setAuthProfileOverride] = useState<string | null>(null)
  const [response, setResponse] = useState<HttpResponseSummary | null>(null)
  const [history, setHistory] = useState<RepeaterHistoryItem[]>([])
  const [saveFindingId, setSaveFindingId] = useState(initialFindingId)
  const [evidenceNote, setEvidenceNote] = useState('')

  const targetsQuery = useQuery({
    queryKey: ['targets'],
    queryFn: () => api.listTargets(),
  })

  const activeTargetId = targetId || targetsQuery.data?.[0]?.id || ''
  const activeTarget = (targetsQuery.data ?? []).find((t) => t.id === activeTargetId) ?? null

  const profilesQuery = useQuery({
    queryKey: ['auth-profiles', activeTargetId],
    queryFn: () => api.listAuthProfiles(activeTargetId),
    enabled: Boolean(activeTargetId),
  })

  const effectiveUrl = urlOverride ?? activeTarget?.base_url ?? ''
  const effectiveAuthProfileId =
    authProfileOverride ?? (profilesQuery.data?.length === 1 ? profilesQuery.data[0].id : '')

  const sendMutation = useMutation({
    mutationFn: () =>
      api.sendRepeaterRequest({
        target_id: scanId ? null : activeTargetId || null,
        scan_id: scanId || null,
        method,
        url: effectiveUrl.trim(),
        headers: parseHeadersText(headersText),
        body: body || null,
        auth_profile_id: effectiveAuthProfileId || null,
      }),
    onSuccess: (res) => {
      setResponse(res)
      setHistory((prev) =>
        [
          {
            id: `${Date.now()}-${Math.random()}`,
            method,
            url: effectiveUrl.trim(),
            headersText,
            body,
            status: res.response_status ?? null,
            timeMs: res.response_time_ms ?? null,
          },
          ...prev,
        ].slice(0, 10),
      )
      pushToast({
        title: `HTTP ${res.response_status ?? '---'}`,
        description: `Completed in ${res.response_time_ms ?? 0} ms`,
        variant: res.error ? 'error' : 'success',
      })
    },
  })

  const saveEvidenceMutation = useMutation({
    mutationFn: () => {
      if (!response || !saveFindingId.trim()) {
        throw new Error('Send a request and provide a Finding ID first.')
      }
      return api.addFindingEvidence(saveFindingId.trim(), {
        request_method: response.request_method,
        request_url: response.request_url,
        request_headers: response.request_headers,
        request_body: response.request_body,
        response_status: response.response_status,
        response_headers: response.response_headers,
        response_body: response.response_body,
        response_time_ms: response.response_time_ms,
        note: evidenceNote.trim() || 'Saved from Repeater',
      })
    },
    onSuccess: () => {
      setEvidenceNote('')
      pushToast({ title: 'Saved as finding evidence', variant: 'success' })
    },
  })

  const handleSubmit = (event: FormEvent) => {
    event.preventDefault()
    if (!effectiveUrl.trim()) return
    sendMutation.mutate()
  }

  return (
    <div className="mx-auto max-w-6xl space-y-8">
      <div>
        <h1 className="text-[28px] leading-tight font-bold tracking-tight">Repeater</h1>
        <p className="mt-1 text-sm text-muted-foreground">
          Edit and resend HTTP requests through the backend scope-locked client with selectable auth
          profiles.
        </p>
      </div>

      <form
        onSubmit={handleSubmit}
        className="space-y-4 rounded-[10px] border border-border bg-card p-6 shadow-card"
      >
        <div className="grid gap-3 md:grid-cols-3">
          <div>
            <label
              htmlFor="rep-target"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Target (scope lock)
            </label>
            <select
              id="rep-target"
              value={activeTargetId}
              onChange={(e) => {
                setTargetId(e.target.value)
                setScanId('')
                setAuthProfileOverride(null)
                if (urlOverride !== null && urlOverride.trim() === '') {
                  setUrlOverride(null)
                }
              }}
              className="h-9 w-full rounded-lg border border-input bg-background px-2.5 text-sm"
            >
              {(targetsQuery.data ?? []).map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="rep-auth"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Auth Profile
            </label>
            <select
              id="rep-auth"
              value={effectiveAuthProfileId}
              onChange={(e) => setAuthProfileOverride(e.target.value)}
              className="h-9 w-full rounded-lg border border-input bg-background px-2.5 text-sm"
            >
              <option value="">None (anonymous)</option>
              {(profilesQuery.data ?? []).map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label} ({p.type})
                </option>
              ))}
            </select>
          </div>

          <div>
            <label
              htmlFor="rep-scan"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Log to Scan ID (optional)
            </label>
            <input
              id="rep-scan"
              type="text"
              value={scanId}
              onChange={(e) => setScanId(e.target.value)}
              placeholder="UUID (optional)"
              className="h-9 w-full rounded-lg border border-input bg-background px-3 font-mono text-xs"
            />
          </div>
        </div>

        <div className="flex flex-wrap gap-2">
          <select
            aria-label="HTTP method"
            value={method}
            onChange={(e) => setMethod(e.target.value)}
            className="h-9 rounded-lg border border-input bg-background px-3 font-mono text-sm font-semibold"
          >
            {METHODS.map((m) => (
              <option key={m} value={m}>
                {m}
              </option>
            ))}
          </select>

          <input
            aria-label="Request URL"
            type="url"
            required
            value={effectiveUrl}
            onChange={(e) => setUrlOverride(e.target.value)}
            placeholder="http://localhost:8080/api/items/1"
            className="h-9 min-w-64 flex-1 rounded-lg border border-input bg-background px-3 font-mono text-sm"
          />

          <Button type="submit" disabled={sendMutation.isPending || !effectiveUrl.trim()}>
            <Send className="size-4" />
            <span>{sendMutation.isPending ? 'Sending...' : 'Send'}</span>
          </Button>
        </div>

        <div className="grid gap-4 md:grid-cols-2">
          <div>
            <label
              htmlFor="rep-headers"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Headers (one per line, Key: Value)
            </label>
            <textarea
              id="rep-headers"
              rows={5}
              value={headersText}
              onChange={(e) => setHeadersText(e.target.value)}
              className="w-full rounded-lg border border-input bg-background p-3 font-mono text-xs"
            />
          </div>
          <div>
            <label
              htmlFor="rep-body"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Request Body
            </label>
            <textarea
              id="rep-body"
              rows={5}
              value={body}
              onChange={(e) => setBody(e.target.value)}
              placeholder='{"key": "value"}'
              className="w-full rounded-lg border border-input bg-background p-3 font-mono text-xs"
            />
          </div>
        </div>
      </form>

      {response && (
        <section className="space-y-4 rounded-xl border border-border bg-card p-5 shadow-card">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-semibold tracking-tight">Response</h2>
            <span className="font-mono text-xs text-muted-foreground">
              Status: {response.response_status ?? '---'} &middot; Time:{' '}
              {response.response_time_ms ?? 0} ms
            </span>
          </div>

          <HttpViewer data={response} defaultTab="response" />

          <div className="grid gap-3 rounded-lg border border-border bg-muted/20 p-4 md:grid-cols-12">
            <div className="md:col-span-4">
              <label
                htmlFor="ev-finding-id"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Finding ID
              </label>
              <input
                id="ev-finding-id"
                type="text"
                value={saveFindingId}
                onChange={(e) => setSaveFindingId(e.target.value)}
                placeholder="Finding UUID"
                className="h-9 w-full rounded-lg border border-input bg-background px-3 font-mono text-xs"
              />
            </div>
            <div className="md:col-span-5">
              <label
                htmlFor="ev-note"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Evidence note
              </label>
              <input
                id="ev-note"
                type="text"
                value={evidenceNote}
                onChange={(e) => setEvidenceNote(e.target.value)}
                placeholder="e.g. Confirmed replay as Bob still returned 200"
                className="h-9 w-full rounded-lg border border-input bg-background px-3 text-sm"
              />
            </div>
            <div className="flex items-end md:col-span-3">
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="w-full"
                disabled={!saveFindingId.trim() || saveEvidenceMutation.isPending}
                onClick={() => saveEvidenceMutation.mutate()}
              >
                <BookmarkPlus className="size-4" />
                <span>
                  {saveEvidenceMutation.isPending ? 'Saving...' : 'Save as evidence note'}
                </span>
              </Button>
            </div>
          </div>
        </section>
      )}

      <section className="space-y-3 rounded-xl border border-border bg-card p-5 shadow-card">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <History className="size-4 text-muted-foreground" />
            <h2 className="text-base font-semibold tracking-tight">Recent Requests (Session)</h2>
          </div>
          <span className="font-mono text-xs text-muted-foreground">{history.length} / 10</span>
        </div>

        {history.length === 0 ? (
          <p className="text-xs text-muted-foreground">
            No requests sent in this session yet. Configure a target and URL above to send your
            first probe.
          </p>
        ) : (
          <div className="divide-y divide-border/70 overflow-hidden rounded-lg border border-border">
            {history.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setMethod(item.method)
                  setUrlOverride(item.url)
                  setHeadersText(item.headersText)
                  setBody(item.body)
                }}
                className="flex w-full items-center justify-between gap-3 px-3.5 py-2.5 text-left text-xs transition-colors hover:bg-surface-elevated"
              >
                <span className="flex min-w-0 items-center gap-2.5">
                  <span className="rounded border border-border bg-surface-recessed px-1.5 py-0.5 font-mono text-[10px] font-semibold">
                    {item.method}
                  </span>
                  <span className="truncate font-mono text-foreground">{item.url}</span>
                </span>
                <span className="shrink-0 font-mono text-muted-foreground tabular-nums">
                  HTTP {item.status ?? '---'} &middot; {item.timeMs ?? 0} ms
                </span>
              </button>
            ))}
          </div>
        )}
      </section>
    </div>
  )
}
