import { MutationCache, QueryCache, QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { useState, type ReactNode } from 'react'

import { ThemeProvider } from '@/components/ThemeProvider'
import { ToastProvider, useToast } from '@/components/ToastProvider'
import { ApiError } from '@/lib/api/client'

function QueryWrapper({ children }: { children: ReactNode }) {
  const { pushToast } = useToast()

  const [queryClient] = useState(
    () =>
      new QueryClient({
        queryCache: new QueryCache({
          onError: (error) => {
            pushToast({
              title: 'Request failed',
              description: error instanceof Error ? error.message : 'Unexpected API error',
              variant: 'error',
            })
          },
        }),
        mutationCache: new MutationCache({
          onError: (error) => {
            pushToast({
              title: 'Action failed',
              description: error instanceof Error ? error.message : 'Unexpected API error',
              variant: 'error',
            })
          },
        }),
        defaultOptions: {
          queries: {
            retry: (failureCount, error) =>
              failureCount < 1 &&
              (!(error instanceof ApiError) || error.status === 0 || error.status === 503),
            refetchOnWindowFocus: false,
            staleTime: 10_000,
          },
          mutations: {
            retry: false,
          },
        },
      }),
  )

  return <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
}

export function AppProviders({ children }: { children: ReactNode }) {
  return (
    <ThemeProvider>
      <ToastProvider>
        <QueryWrapper>{children}</QueryWrapper>
      </ToastProvider>
    </ThemeProvider>
  )
}
