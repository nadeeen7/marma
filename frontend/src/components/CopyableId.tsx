import { Check, Copy } from 'lucide-react'
import { useState } from 'react'

import { cn } from '@/lib/utils'

interface CopyableIdProps {
  id: string
  className?: string
}

export function CopyableId({ id, className }: CopyableIdProps) {
  const [copied, setCopied] = useState(false)

  const handleCopy = (event: React.MouseEvent) => {
    event.preventDefault()
    event.stopPropagation()
    void navigator.clipboard?.writeText(id)
    setCopied(true)
    window.setTimeout(() => setCopied(false), 1500)
  }

  return (
    <span
      className={cn(
        'group/copy inline-flex items-center gap-1 font-mono text-[11px] text-muted-foreground',
        className,
      )}
      title={id}
    >
      <span>{id.slice(0, 8)}&hellip;</span>
      <button
        type="button"
        onClick={handleCopy}
        aria-label={`Copy ID ${id}`}
        className="inline-flex size-4 items-center justify-center rounded text-muted-foreground/70 opacity-60 transition-opacity group-hover/copy:opacity-100 hover:bg-surface-elevated hover:text-foreground"
      >
        {copied ? (
          <Check className="size-3.5 text-status-success" strokeWidth={1.75} />
        ) : (
          <Copy className="size-3.5" strokeWidth={1.75} />
        )}
      </button>
    </span>
  )
}
