import { useMemo } from 'react'

import { computeLineDiff } from '@/lib/diff'
import { cn } from '@/lib/utils'

interface DiffViewerProps {
  baselineLabel?: string
  candidateLabel?: string
  baselineText: string | null | undefined
  candidateText: string | null | undefined
  className?: string
}

export function DiffViewer({
  baselineLabel = 'Baseline response',
  candidateLabel = 'Finding response',
  baselineText,
  candidateText,
  className,
}: DiffViewerProps) {
  const lines = useMemo(
    () => computeLineDiff(baselineText, candidateText),
    [baselineText, candidateText],
  )

  const stats = useMemo(() => {
    let added = 0
    let removed = 0
    for (const line of lines) {
      if (line.kind === 'added') added++
      if (line.kind === 'removed') removed++
    }
    return { added, removed }
  }, [lines])

  if (lines.length === 0) {
    return (
      <div className="rounded-lg border border-border bg-muted/20 p-4 text-xs text-muted-foreground">
        No response bodies available to diff.
      </div>
    )
  }

  return (
    <div
      className={cn('overflow-hidden rounded-lg border border-border bg-card font-mono', className)}
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/40 px-3 py-2 font-sans text-xs">
        <span className="text-muted-foreground">
          {baselineLabel} &rarr; {candidateLabel}
        </span>
        <div className="flex items-center gap-2 font-mono">
          {stats.added === 0 && stats.removed === 0 ? (
            <span className="text-muted-foreground">Identical bodies</span>
          ) : (
            <>
              <span className="text-status-success">+{stats.added}</span>
              <span className="text-status-danger">-{stats.removed}</span>
            </>
          )}
        </div>
      </div>

      <div className="max-h-96 overflow-auto text-xs leading-5">
        {lines.map((line, idx) => (
          <div
            key={idx}
            className={cn(
              'flex whitespace-pre-wrap break-words px-2 py-0.5',
              line.kind === 'added' && 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300',
              line.kind === 'removed' && 'bg-red-500/15 text-red-700 dark:text-red-300',
              line.kind === 'same' && 'text-foreground/85',
            )}
          >
            <span className="w-8 shrink-0 pr-2 text-right text-muted-foreground/70 select-none">
              {line.lineNumberA ?? ''}
            </span>
            <span className="w-8 shrink-0 pr-2 text-right text-muted-foreground/70 select-none">
              {line.lineNumberB ?? ''}
            </span>
            <span
              className={cn(
                'mr-1.5 w-5 shrink-0 rounded text-center font-bold select-none',
                line.kind === 'added' && 'bg-emerald-500/20 text-emerald-700 dark:text-emerald-300',
                line.kind === 'removed' && 'bg-red-500/20 text-red-700 dark:text-red-300',
              )}
            >
              {line.kind === 'added' ? '+' : line.kind === 'removed' ? '-' : ' '}
            </span>
            <span className="min-w-0 flex-1">{line.text}</span>
          </div>
        ))}
      </div>
    </div>
  )
}
