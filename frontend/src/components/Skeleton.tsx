import { cn } from '@/lib/utils'

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('animate-pulse rounded-md bg-surface-elevated', className)} />
}

export function CardSkeleton({ className }: { className?: string }) {
  return (
    <div
      className={cn('space-y-3 rounded-xl border border-border bg-card p-5', className)}
      aria-busy="true"
    >
      <div className="flex items-center justify-between">
        <Skeleton className="h-4 w-24" />
        <Skeleton className="size-8 rounded-lg" />
      </div>
      <Skeleton className="h-7 w-16" />
      <Skeleton className="h-3 w-32" />
    </div>
  )
}

export function TableSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <div className="space-y-2.5 rounded-xl border border-border bg-card p-4" aria-busy="true">
      <div className="flex items-center justify-between pb-1">
        <Skeleton className="h-7 w-48" />
        <Skeleton className="h-4 w-16" />
      </div>
      {Array.from({ length: rows }).map((_, idx) => (
        <Skeleton key={idx} className="h-10 w-full rounded-lg" />
      ))}
    </div>
  )
}
