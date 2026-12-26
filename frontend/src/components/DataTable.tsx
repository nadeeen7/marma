import { ArrowDown, ArrowUp, ArrowUpDown, ChevronLeft, ChevronRight, Search } from 'lucide-react'
import { useMemo, useState, type ReactNode } from 'react'

import { EmptyState } from '@/components/EmptyState'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

export interface DataTableColumn<T> {
  id: string
  header: string
  accessor: (row: T) => string | number | boolean | null | undefined
  cell?: (row: T) => ReactNode
  sortable?: boolean
  className?: string
}

interface DataTableProps<T> {
  data: T[]
  columns: DataTableColumn<T>[]
  getRowKey: (row: T) => string
  searchPlaceholder?: string
  pageSize?: number
  emptyTitle?: string
  emptyDescription?: string
  className?: string
}

type SortDirection = 'asc' | 'desc'

export function DataTable<T>({
  data,
  columns,
  getRowKey,
  searchPlaceholder = 'Filter rows...',
  pageSize = 10,
  emptyTitle = 'No matching rows',
  emptyDescription = 'Try adjusting your search query.',
  className,
}: DataTableProps<T>) {
  const [query, setQuery] = useState('')
  const [sortCol, setSortCol] = useState<string | null>(null)
  const [sortDir, setSortDir] = useState<SortDirection>('asc')
  const [page, setPage] = useState(0)

  const filtered = useMemo(() => {
    const trimmed = query.trim().toLowerCase()
    if (!trimmed) return data
    return data.filter((row) =>
      columns.some((col) => {
        const val = col.accessor(row)
        return val !== null && val !== undefined && String(val).toLowerCase().includes(trimmed)
      }),
    )
  }, [data, columns, query])

  const sorted = useMemo(() => {
    if (!sortCol) return filtered
    const col = columns.find((c) => c.id === sortCol)
    if (!col) return filtered

    return [...filtered].sort((a, b) => {
      const av = col.accessor(a)
      const bv = col.accessor(b)
      if (av === bv) return 0
      if (av === null || av === undefined) return 1
      if (bv === null || bv === undefined) return -1
      const cmp =
        typeof av === 'number' && typeof bv === 'number'
          ? av - bv
          : String(av).localeCompare(String(bv))
      return sortDir === 'asc' ? cmp : -cmp
    })
  }, [filtered, columns, sortCol, sortDir])

  const totalPages = Math.max(1, Math.ceil(sorted.length / pageSize))
  const safePage = Math.min(page, totalPages - 1)
  const visibleRows = sorted.slice(safePage * pageSize, safePage * pageSize + pageSize)

  const handleSort = (colId: string) => {
    if (sortCol !== colId) {
      setSortCol(colId)
      setSortDir('asc')
      return
    }
    if (sortDir === 'asc') {
      setSortDir('desc')
    } else {
      setSortCol(null)
      setSortDir('asc')
    }
  }

  return (
    <div className={cn('space-y-3', className)}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="relative w-full max-w-xs">
          <Search
            className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground"
            strokeWidth={1.75}
          />
          <input
            type="search"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setPage(0)
            }}
            placeholder={searchPlaceholder}
            aria-label={searchPlaceholder}
            className="h-8 w-full rounded-lg border border-input bg-background pr-3 pl-8 text-sm text-foreground placeholder:text-muted-foreground focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
          />
        </div>
        <span className="font-mono text-xs text-muted-foreground tabular-nums">
          {sorted.length} {sorted.length === 1 ? 'row' : 'rows'}
        </span>
      </div>

      {visibleRows.length === 0 ? (
        <EmptyState title={emptyTitle} description={emptyDescription} />
      ) : (
        <div className="overflow-x-auto rounded-[10px] border border-border bg-card shadow-card">
          <table className="w-full border-collapse text-left text-sm">
            <thead className="sticky top-0 z-10 bg-surface-elevated">
              <tr className="border-b border-border">
                {columns.map((col) => {
                  const isSorted = sortCol === col.id
                  const SortIcon = !isSorted ? ArrowUpDown : sortDir === 'asc' ? ArrowUp : ArrowDown
                  return (
                    <th
                      key={col.id}
                      className={cn(
                        'px-3.5 py-2.5 text-[11px] font-semibold tracking-wider whitespace-nowrap text-muted-foreground uppercase',
                        isSorted && 'text-foreground',
                        col.className,
                      )}
                    >
                      {col.sortable ? (
                        <button
                          type="button"
                          onClick={() => handleSort(col.id)}
                          className={cn(
                            'inline-flex items-center gap-1.5 rounded px-1 py-0.5 transition-colors duration-150 hover:text-foreground',
                            isSorted && 'text-primary',
                          )}
                        >
                          <span>{col.header}</span>
                          <SortIcon
                            className={cn(
                              'size-3.5 transition-transform duration-150',
                              isSorted ? 'text-primary opacity-100' : 'opacity-50',
                            )}
                          />
                        </button>
                      ) : (
                        col.header
                      )}
                    </th>
                  )
                })}
              </tr>
            </thead>
            <tbody>
              {visibleRows.map((row) => (
                <tr
                  key={getRowKey(row)}
                  className="border-b border-border/60 transition-colors duration-150 last:border-b-0 hover:bg-surface-elevated"
                >
                  {columns.map((col) => (
                    <td key={col.id} className={cn('px-3.5 py-2.5 align-middle', col.className)}>
                      {col.cell ? col.cell(row) : String(col.accessor(row) ?? '')}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {totalPages > 1 && (
        <div className="flex items-center justify-end gap-2 text-xs text-muted-foreground">
          <span>
            Page {safePage + 1} of {totalPages}
          </span>
          <Button
            variant="outline"
            size="icon-xs"
            disabled={safePage === 0}
            onClick={() => setPage((p) => Math.max(0, p - 1))}
            aria-label="Previous page"
          >
            <ChevronLeft className="size-3.5" strokeWidth={1.75} />
          </Button>
          <Button
            variant="outline"
            size="icon-xs"
            disabled={safePage >= totalPages - 1}
            onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
            aria-label="Next page"
          >
            <ChevronRight className="size-3.5" strokeWidth={1.75} />
          </Button>
        </div>
      )}
    </div>
  )
}
