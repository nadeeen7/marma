import { X } from 'lucide-react'
import { useState, type KeyboardEvent } from 'react'

import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'

interface HostTagInputProps {
  value: string[]
  onChange: (hosts: string[]) => void
  placeholder?: string
  className?: string
  id?: string
}

function normalizeHost(raw: string): string {
  const trimmed = raw.trim()
  if (!trimmed) return ''
  try {
    if (trimmed.includes('://')) {
      return new URL(trimmed).host.toLowerCase()
    }
  } catch {
    // Keep trimmed value when not a full URL.
  }
  return trimmed.replace(/\/+$/, '').toLowerCase()
}

export function HostTagInput({
  value,
  onChange,
  placeholder = 'e.g. localhost:8080 or api.example.com',
  className,
  id,
}: HostTagInputProps) {
  const [draft, setDraft] = useState('')

  const addHost = (raw: string) => {
    const cleaned = normalizeHost(raw)
    if (!cleaned || value.includes(cleaned)) {
      setDraft('')
      return
    }
    onChange([...value, cleaned])
    setDraft('')
  }

  const removeHost = (host: string) => {
    onChange(value.filter((item) => item !== host))
  }

  const handleKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key === 'Enter' || event.key === ',') {
      event.preventDefault()
      addHost(draft)
    } else if (event.key === 'Backspace' && !draft && value.length > 0) {
      onChange(value.slice(0, -1))
    }
  }

  return (
    <div className={cn('space-y-2', className)}>
      <div className="flex gap-2">
        <input
          id={id}
          type="text"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder={placeholder}
          className="h-9 flex-1 rounded-lg border border-input bg-background px-3 text-sm text-foreground placeholder:text-muted-foreground focus:border-ring focus:ring-2 focus:ring-ring/40 focus:outline-none"
        />
        <Button type="button" variant="outline" size="sm" onClick={() => addHost(draft)}>
          Add host
        </Button>
      </div>

      {value.length > 0 && (
        <div className="flex flex-wrap gap-1.5">
          {value.map((host) => (
            <span
              key={host}
              className="inline-flex items-center gap-1 rounded-md border border-border bg-muted px-2 py-0.5 font-mono text-xs text-foreground"
            >
              <span>{host}</span>
              <button
                type="button"
                onClick={() => removeHost(host)}
                aria-label={`Remove host ${host}`}
                className="rounded p-0.5 text-muted-foreground hover:bg-background hover:text-foreground"
              >
                <X className="size-3" />
              </button>
            </span>
          ))}
        </div>
      )}
    </div>
  )
}
