import type { Severity } from '@/lib/api/types'
import { cn } from '@/lib/utils'

const SEVERITY_STYLES: Record<Severity, { label: string; dotClass: string; className: string }> = {
  critical: {
    label: 'Critical',
    dotClass: 'bg-severity-critical',
    className: 'bg-severity-critical-bg text-severity-critical border-severity-critical-border',
  },
  high: {
    label: 'High',
    dotClass: 'bg-severity-high',
    className: 'bg-severity-high-bg text-severity-high border-severity-high-border',
  },
  medium: {
    label: 'Medium',
    dotClass: 'bg-severity-medium',
    className: 'bg-severity-medium-bg text-severity-medium border-severity-medium-border',
  },
  low: {
    label: 'Low',
    dotClass: 'bg-severity-low',
    className: 'bg-severity-low-bg text-severity-low border-severity-low-border',
  },
  info: {
    label: 'Info',
    dotClass: 'bg-severity-info',
    className: 'bg-severity-info-bg text-severity-info border-severity-info-border',
  },
}

interface SeverityBadgeProps {
  severity: Severity
  size?: 'sm' | 'md'
  className?: string
}

export function SeverityBadge({ severity, size = 'sm', className }: SeverityBadgeProps) {
  const style = SEVERITY_STYLES[severity]
  return (
    <span
      data-severity={severity}
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md border px-[10px] py-[4px] font-mono text-[12px] font-bold tracking-wider uppercase',
        size === 'md' && 'text-[13px]',
        style.className,
        className,
      )}
    >
      <span className={cn('size-1.5 rounded-full', style.dotClass)} aria-hidden="true" />
      {style.label}
    </span>
  )
}
