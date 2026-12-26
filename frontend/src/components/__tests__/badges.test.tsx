import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'

import { SeverityBadge } from '@/components/SeverityBadge'
import { StatusBadge, type AnyStatus } from '@/components/StatusBadge'
import type { Severity } from '@/lib/api/types'

describe('SeverityBadge', () => {
  const cases: Array<[Severity, string, string]> = [
    ['critical', 'Critical', 'text-severity-critical'],
    ['high', 'High', 'text-severity-high'],
    ['medium', 'Medium', 'text-severity-medium'],
    ['low', 'Low', 'text-severity-low'],
    ['info', 'Info', 'text-severity-info'],
  ]

  it.each(cases)('renders %s with design token class', (severity, label, tokenClass) => {
    render(<SeverityBadge severity={severity} />)
    const badge = screen.getByText(label)
    expect(badge).toBeInTheDocument()
    expect(badge).toHaveAttribute('data-severity', severity)
    expect(badge.className).toContain(tokenClass)
  })
})

describe('StatusBadge', () => {
  const cases: Array<[AnyStatus, string, string]> = [
    ['queued', 'Queued', 'text-status-neutral'],
    ['running', 'Running', 'text-status-active'],
    ['completed', 'Completed', 'text-status-success'],
    ['cancelled', 'Cancelled', 'text-status-neutral'],
    ['passed', 'Passed', 'text-status-success'],
    ['finding', 'Finding', 'text-status-warning'],
    ['skipped', 'Skipped', 'text-status-neutral'],
    ['failed', 'Failed', 'text-status-danger'],
    ['open', 'Open', 'text-status-danger'],
    ['fixed', 'Fixed', 'text-status-success'],
    ['accepted', 'Accepted', 'text-status-warning'],
    ['false_positive', 'False Positive', 'text-status-neutral'],
  ]

  it.each(cases)('renders %s with semantic status token class', (status, label, tokenClass) => {
    render(<StatusBadge status={status} />)
    const badge = screen.getByText(label)
    expect(badge).toBeInTheDocument()
    expect(badge).toHaveAttribute('data-status', status)
    expect(badge.className).toContain(tokenClass)
  })
})
