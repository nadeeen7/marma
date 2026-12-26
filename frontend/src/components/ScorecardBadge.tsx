import { ChevronDown, Info, ShieldAlert } from 'lucide-react'
import { useState } from 'react'

import type { TargetScorecardResponse } from '@/lib/api'
import { cn } from '@/lib/utils'

const GRADE_STYLES: Record<string, string> = {
  A: 'bg-[#2E6F40] border-[#46915B] text-[#F8FAF8]',
  B: 'bg-[#4A7A3D] border-[#649B55] text-[#F8FAF8]',
  C: 'bg-[#B87314] border-[#D48D2A] text-white',
  D: 'bg-[#C9702E] border-[#DF8A4B] text-white',
  F: 'bg-[#B3261E] border-[#D3443C] text-white',
}

export function ScorecardBadge({
  grade,
  size = 'md',
  className,
}: {
  grade: string
  size?: 'sm' | 'md' | 'lg'
  className?: string
}) {
  const upper = grade.toUpperCase()
  const style = GRADE_STYLES[upper] ?? GRADE_STYLES.F
  const sizeClass =
    size === 'lg' ? 'size-16 text-[26px]' : size === 'sm' ? 'size-7 text-xs' : 'size-12 text-[19px]'

  return (
    <span
      data-grade={upper}
      className={cn(
        'inline-flex shrink-0 items-center justify-center rounded-full border-2 font-mono leading-none font-bold tracking-tight',
        style,
        sizeClass,
        className,
      )}
    >
      {upper}
    </span>
  )
}

export function TargetScorecardCard({ scorecard }: { scorecard: TargetScorecardResponse }) {
  const [expanded, setExpanded] = useState(false)

  const rows: Array<{ key: 'critical' | 'high' | 'medium' | 'low'; label: string }> = [
    { key: 'critical', label: 'Critical (-25)' },
    { key: 'high', label: 'High (-10)' },
    { key: 'medium', label: 'Medium (-4)' },
    { key: 'low', label: 'Low (-1)' },
  ]

  return (
    <section className="rounded-xl border border-border bg-card p-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <ScorecardBadge grade={scorecard.grade} size="lg" />
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h2 className="text-base font-semibold tracking-tight">Security Scorecard</h2>
              {scorecard.grade_cap.applied && (
                <span className="inline-flex items-center gap-1 rounded-md border border-severity-high-border bg-severity-high-bg px-2 py-0.5 text-[11px] font-medium text-severity-high">
                  <ShieldAlert className="size-3" />
                  <span>
                    Capped at {scorecard.grade_cap.maximum_grade} ({scorecard.grade_cap.reason})
                  </span>
                </span>
              )}
            </div>
            <p className="mt-1 font-mono text-sm text-foreground tabular-nums">
              <span className="font-semibold">{scorecard.score}</span>
              <span className="text-muted-foreground"> / 100</span>
              <span className="mx-2 text-muted-foreground">&middot;</span>
              <span className="text-xs text-muted-foreground">
                {scorecard.open_findings} open{' '}
                {scorecard.open_findings === 1 ? 'finding' : 'findings'}
              </span>
            </p>
          </div>
        </div>

        <button
          type="button"
          aria-expanded={expanded}
          onClick={() => setExpanded((prev) => !prev)}
          onKeyDown={(e) => {
            if (e.key === 'Escape' && expanded) setExpanded(false)
          }}
          className="group inline-flex items-center gap-1.5 rounded-lg border border-border bg-muted/40 px-3 py-1.5 text-xs font-medium text-foreground transition-colors hover:border-primary/40 hover:bg-muted focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
        >
          <Info className="size-3.5 text-muted-foreground group-hover:text-primary" />
          <span>Severity breakdown</span>
          <ChevronDown
            className={cn('size-3.5 transition-transform duration-150', expanded && 'rotate-180')}
          />
        </button>
      </div>

      {expanded && (
        <div className="mt-4 border-t border-border pt-4">
          <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
            {rows.map(({ key, label }) => (
              <div
                key={key}
                className="rounded-lg border border-border/80 bg-muted/30 px-3 py-2 text-xs"
              >
                <p className="text-muted-foreground">{label}</p>
                <p className="mt-1 font-mono font-semibold tabular-nums">
                  {scorecard.severity_breakdown[key]} open{' '}
                  <span className="text-muted-foreground">(-{scorecard.deductions[key]})</span>
                </p>
              </div>
            ))}
            <div className="rounded-lg border border-border/80 bg-muted/50 px-3 py-2 text-xs">
              <p className="text-muted-foreground">Total Deductions</p>
              <p className="mt-1 font-mono font-semibold tabular-nums">
                -{scorecard.deductions.total} pts
              </p>
            </div>
          </div>
        </div>
      )}
    </section>
  )
}
