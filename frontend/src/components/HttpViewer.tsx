import { Check, Copy } from 'lucide-react'
import { useState } from 'react'

import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

export interface HttpViewerData {
  request_method: string
  request_url: string
  request_headers: Record<string, string>
  request_body?: string | null
  response_status?: number | null
  response_headers?: Record<string, string>
  response_body?: string | null
  response_time_ms?: number | null
  note?: string | null
}

function formatRawRequest(data: HttpViewerData): string {
  const lines = [`${data.request_method} ${data.request_url} HTTP/1.1`]
  for (const [k, v] of Object.entries(data.request_headers ?? {})) {
    lines.push(`${k}: ${v}`)
  }
  if (data.request_body) {
    lines.push('', data.request_body)
  }
  return lines.join('\n')
}

function formatRawResponse(data: HttpViewerData): string {
  const status = data.response_status ?? '---'
  const lines = [`HTTP/1.1 ${status}`]
  for (const [k, v] of Object.entries(data.response_headers ?? {})) {
    lines.push(`${k}: ${v}`)
  }
  if (data.response_body) {
    lines.push('', data.response_body)
  }
  return lines.join('\n')
}

function tryPrettyJson(body: string | null | undefined): string | null {
  if (!body) return null
  const trimmed = body.trim()
  if (!trimmed.startsWith('{') && !trimmed.startsWith('[')) return null
  try {
    return JSON.stringify(JSON.parse(trimmed), null, 2)
  } catch {
    return null
  }
}

function statusTone(status: number | null | undefined): string {
  if (!status) return 'text-status-neutral'
  if (status >= 200 && status < 300) return 'text-status-success'
  if (status >= 300 && status < 400) return 'text-status-active'
  if (status >= 400 && status < 500) return 'text-status-warning'
  return 'text-status-danger'
}

interface HttpViewerProps {
  data: HttpViewerData
  defaultTab?: 'request' | 'response'
  hideTabs?: boolean
  className?: string
}

export function HttpViewer({
  data,
  defaultTab = 'request',
  hideTabs = false,
  className,
}: HttpViewerProps) {
  const [tab, setTab] = useState<'request' | 'response'>(defaultTab)
  const [copied, setCopied] = useState(false)

  const handleCopy = async () => {
    const raw = tab === 'request' ? formatRawRequest(data) : formatRawResponse(data)
    try {
      await navigator.clipboard.writeText(raw)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1500)
    } catch {
      // Clipboard API may be unavailable in non-secure contexts.
    }
  }

  const headers = tab === 'request' ? (data.request_headers ?? {}) : (data.response_headers ?? {})
  const body = tab === 'request' ? data.request_body : data.response_body
  const prettyBody = tryPrettyJson(body) ?? body

  return (
    <div
      className={cn('overflow-hidden rounded-lg border border-border bg-card font-mono', className)}
    >
      <div className="flex items-center justify-between gap-2 border-b border-border bg-muted/40 px-3 py-2">
        {hideTabs ? (
          <div className="flex min-w-0 items-center gap-2 text-xs">
            <span className="shrink-0 font-semibold text-foreground uppercase">
              {tab === 'request' ? data.request_method : 'Response'}
            </span>
            {tab === 'response' && data.response_status != null && (
              <span className={cn('shrink-0 font-semibold', statusTone(data.response_status))}>
                HTTP {data.response_status}
              </span>
            )}
            {tab === 'request' && (
              <span className="truncate text-muted-foreground">{data.request_url}</span>
            )}
            {data.response_time_ms != null && (
              <span className="shrink-0 text-muted-foreground">· {data.response_time_ms} ms</span>
            )}
          </div>
        ) : (
          <div className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setTab('request')}
              className={cn(
                'rounded-md px-2.5 py-1 text-xs font-medium transition-colors',
                tab === 'request'
                  ? 'bg-background text-foreground shadow-sm'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              Request
            </button>
            <button
              type="button"
              onClick={() => setTab('response')}
              className={cn(
                'rounded-md px-2.5 py-1 text-xs font-medium transition-colors',
                tab === 'response'
                  ? 'bg-background text-foreground shadow-sm'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              Response
              {data.response_status != null && (
                <span className={cn('ml-1.5', statusTone(data.response_status))}>
                  {data.response_status}
                </span>
              )}
            </button>
            {data.response_time_ms != null && (
              <span className="ml-2 text-xs text-muted-foreground">{data.response_time_ms} ms</span>
            )}
          </div>
        )}

        <Button
          variant="ghost"
          size="xs"
          onClick={() => void handleCopy()}
          aria-label={`Copy ${tab}`}
        >
          {copied ? (
            <Check className="size-3.5 text-status-success" />
          ) : (
            <Copy className="size-3.5" />
          )}
          <span>{copied ? 'Copied' : 'Copy'}</span>
        </Button>
      </div>

      {data.note && (
        <div className="border-b border-border bg-muted/20 px-3 py-1.5 font-sans text-xs text-muted-foreground">
          {data.note}
        </div>
      )}

      <div className="max-h-96 overflow-auto p-3 text-xs leading-relaxed">
        {tab === 'request' ? (
          <div className="mb-2 break-all">
            <span className="font-semibold text-status-active">{data.request_method}</span>{' '}
            <span className="text-foreground">{data.request_url}</span>{' '}
            <span className="text-muted-foreground">HTTP/1.1</span>
          </div>
        ) : (
          <div className="mb-2">
            <span className="text-muted-foreground">HTTP/1.1</span>{' '}
            <span className={cn('font-semibold', statusTone(data.response_status))}>
              {data.response_status ?? '---'}
            </span>
          </div>
        )}

        <div className="space-y-0.5">
          {Object.entries(headers).map(([key, value]) => (
            <div key={key} className="break-all">
              <span className="text-severity-low">{key}</span>
              <span className="text-muted-foreground">: </span>
              {value === '[REDACTED]' ? (
                <span className="rounded bg-severity-critical-bg px-1 py-0.5 text-severity-critical">
                  {value}
                </span>
              ) : (
                <span className="text-foreground/90">{value}</span>
              )}
            </div>
          ))}
        </div>

        {prettyBody && (
          <pre className="mt-3 overflow-x-auto border-t border-border pt-3 whitespace-pre-wrap break-words text-status-success">
            {prettyBody}
          </pre>
        )}
      </div>
    </div>
  )
}
