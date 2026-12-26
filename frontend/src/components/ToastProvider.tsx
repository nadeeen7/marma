import { AlertCircle, CheckCircle2, Info, X } from 'lucide-react'
import { createContext, useCallback, useContext, useState, type ReactNode } from 'react'

import { cn } from '@/lib/utils'

export type ToastVariant = 'default' | 'error' | 'success'

export interface ToastInput {
  title: string
  description?: string
  variant?: ToastVariant
  durationMs?: number
}

interface ToastItem extends ToastInput {
  id: number
  variant: ToastVariant
}

interface ToastContextValue {
  pushToast: (toast: ToastInput) => void
  dismissToast: (id: number) => void
}

const ToastContext = createContext<ToastContextValue | null>(null)
let nextToastId = 1

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<ToastItem[]>([])

  const dismissToast = useCallback((id: number) => {
    setToasts((prev) => prev.filter((item) => item.id !== id))
  }, [])

  const pushToast = useCallback(
    ({ title, description, variant = 'default', durationMs = 5000 }: ToastInput) => {
      const id = nextToastId++
      setToasts((prev) => [...prev.slice(-4), { id, title, description, variant, durationMs }])
      if (durationMs > 0) {
        window.setTimeout(() => dismissToast(id), durationMs)
      }
    },
    [dismissToast],
  )

  return (
    <ToastContext.Provider value={{ pushToast, dismissToast }}>
      {children}
      <div
        aria-live="polite"
        className="pointer-events-none fixed top-16 right-6 z-50 flex w-full max-w-sm flex-col gap-2"
      >
        {toasts.map((toast) => (
          <div
            key={toast.id}
            role={toast.variant === 'error' ? 'alert' : 'status'}
            className={cn(
              'pointer-events-auto flex items-start gap-3 rounded-lg border border-border bg-card p-3.5 text-card-foreground shadow-xl',
              toast.variant === 'error' &&
                'border-status-danger-border border-l-4 border-l-status-danger',
              toast.variant === 'success' &&
                'border-status-success-border border-l-4 border-l-status-success',
            )}
          >
            {toast.variant === 'error' && (
              <AlertCircle className="mt-0.5 size-4 shrink-0 text-status-danger" />
            )}
            {toast.variant === 'success' && (
              <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-status-success" />
            )}
            {toast.variant === 'default' && (
              <Info className="mt-0.5 size-4 shrink-0 text-status-active" />
            )}
            <div className="min-w-0 flex-1">
              <p className="text-sm font-medium">{toast.title}</p>
              {toast.description && (
                <p className="mt-0.5 text-xs text-muted-foreground">{toast.description}</p>
              )}
            </div>
            <button
              type="button"
              onClick={() => dismissToast(toast.id)}
              aria-label="Dismiss notification"
              className="rounded p-0.5 text-muted-foreground hover:bg-muted hover:text-foreground"
            >
              <X className="size-3.5" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  )
}

// eslint-disable-next-line react-refresh/only-export-components
export function useToast(): ToastContextValue {
  const ctx = useContext(ToastContext)
  if (!ctx) {
    throw new Error('useToast must be used inside ToastProvider')
  }
  return ctx
}
