import { ChevronDown, ChevronRight } from 'lucide-react'
import { useState } from 'react'

import { cn } from '@/lib/utils'

interface JsonNodeProps {
  label?: string
  value: unknown
  depth: number
  defaultExpandedDepth: number
}

function renderPrimitive(value: unknown) {
  if (value === null) {
    return <span className="text-muted-foreground italic">null</span>
  }
  if (typeof value === 'boolean') {
    return <span className="text-severity-medium">{String(value)}</span>
  }
  if (typeof value === 'number') {
    return <span className="text-severity-low">{value}</span>
  }
  if (typeof value === 'string') {
    if (value === '[REDACTED]') {
      return (
        <span className="rounded bg-severity-critical-bg px-1 py-0.5 text-severity-critical">
          {value}
        </span>
      )
    }
    return <span className="text-status-success">&quot;{value}&quot;</span>
  }
  return <span>{String(value)}</span>
}

function JsonNode({ label, value, depth, defaultExpandedDepth }: JsonNodeProps) {
  const isObject = value !== null && typeof value === 'object'
  const isArray = Array.isArray(value)
  const [expanded, setExpanded] = useState(depth < defaultExpandedDepth)

  if (!isObject) {
    return (
      <div className="flex items-start gap-1 py-0.5 leading-5" style={{ paddingLeft: depth * 14 }}>
        {label !== undefined && <span className="text-foreground/90">{label}:</span>}
        {renderPrimitive(value)}
      </div>
    )
  }

  const entries = isArray
    ? value.map((item, idx) => [String(idx), item] as const)
    : Object.entries(value as Record<string, unknown>)

  const openBracket = isArray ? '[' : '{'
  const closeBracket = isArray ? ']' : '}'
  const countLabel = isArray ? `${entries.length} items` : `${entries.length} keys`

  return (
    <div>
      <button
        type="button"
        onClick={() => setExpanded((prev) => !prev)}
        className="flex w-full items-center gap-1 rounded py-0.5 text-left leading-5 hover:bg-muted/60"
        style={{ paddingLeft: depth * 14 }}
      >
        {expanded ? (
          <ChevronDown className="size-3.5 shrink-0 text-muted-foreground" />
        ) : (
          <ChevronRight className="size-3.5 shrink-0 text-muted-foreground" />
        )}
        {label !== undefined && <span className="text-foreground/90">{label}:</span>}
        <span className="text-muted-foreground">
          {openBracket}
          {!expanded && (
            <>
              <span className="mx-1 text-xs">{countLabel}</span>
              {closeBracket}
            </>
          )}
        </span>
      </button>

      {expanded && (
        <div>
          {entries.map(([k, v]) => (
            <JsonNode
              key={k}
              label={k}
              value={v}
              depth={depth + 1}
              defaultExpandedDepth={defaultExpandedDepth}
            />
          ))}
          <div className="text-muted-foreground" style={{ paddingLeft: depth * 14 + 18 }}>
            {closeBracket}
          </div>
        </div>
      )}
    </div>
  )
}

interface JsonViewerProps {
  data: unknown
  defaultExpandedDepth?: number
  className?: string
}

export function JsonViewer({ data, defaultExpandedDepth = 2, className }: JsonViewerProps) {
  return (
    <div
      className={cn(
        'overflow-x-auto rounded-lg border border-border bg-muted/30 p-3 font-mono text-xs',
        className,
      )}
    >
      <JsonNode value={data} depth={0} defaultExpandedDepth={defaultExpandedDepth} />
    </div>
  )
}
