import type { CheckResultStatus, FindingStatus, ScanStatus } from '@/lib/api/types'
import { cn } from '@/lib/utils'

export type AnyStatus = ScanStatus | CheckResultStatus | FindingStatus

const STATUS_STYLES: Record<AnyStatus, { label: string; dotClass: string; className: string }> = {
  // Scan statuses
  queued: {
    label: 'Queued',
    dotClass: 'bg-status-neutral',
    className: 'bg-status-neutral-bg text-status-neutral border-status-neutral-border',
  },
  running: {
    label: 'Running',
    dotClass: 'bg-status-active animate-pulse',
    className: 'bg-status-active-bg text-status-active border-status-active-border',
  },
  completed: {
    label: 'Completed',
    dotClass: 'bg-status-success',
    className: 'bg-status-success-bg text-status-success border-status-success-border',
  },
  cancelled: {
    label: 'Cancelled',
    dotClass: 'bg-status-neutral',
    className: 'bg-status-neutral-bg text-status-neutral border-status-neutral-border',
  },

  // Check result statuses
  passed: {
    label: 'Passed',
    dotClass: 'bg-status-success',
    className: 'bg-status-success-bg text-status-success border-status-success-border',
  },
  finding: {
    label: 'Finding',
    dotClass: 'bg-status-warning',
    className: 'bg-status-warning-bg text-status-warning border-status-warning-border',
  },
  skipped: {
    label: 'Skipped',
    dotClass: 'bg-status-neutral',
    className: 'bg-status-neutral-bg text-status-neutral border-status-neutral-border',
  },
  failed: {
    label: 'Failed',
    dotClass: 'bg-status-danger',
    className: 'bg-status-danger-bg text-status-danger border-status-danger-border',
  },

  // Finding statuses
  open: {
    label: 'Open',
    dotClass: 'bg-status-danger',
    className: 'bg-status-danger-bg text-status-danger border-status-danger-border',
  },
  fixed: {
    label: 'Fixed',
    dotClass: 'bg-status-success',
    className: 'bg-status-success-bg text-status-success border-status-success-border',
  },
  accepted: {
    label: 'Accepted',
    dotClass: 'bg-status-warning',
    className: 'bg-status-warning-bg text-status-warning border-status-warning-border',
  },
  false_positive: {
    label: 'False Positive',
    dotClass: 'bg-status-neutral',
    className: 'bg-status-neutral-bg text-status-neutral border-status-neutral-border',
  },
}

interface StatusBadgeProps {
  status: AnyStatus
  label?: string
  className?: string
}

export function StatusBadge({ status, label, className }: StatusBadgeProps) {
  const style = STATUS_STYLES[status]
  return (
    <span
      data-status={status}
      className={cn(
        'inline-flex items-center gap-1.5 rounded-md border px-[10px] py-[4px] text-[12px] font-bold',
        style.className,
        className,
      )}
    >
      <span className={cn('size-1.5 rounded-full', style.dotClass)} aria-hidden="true" />
      {label ?? style.label}
    </span>
  )
}
