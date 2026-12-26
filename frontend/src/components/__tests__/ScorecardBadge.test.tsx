import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { describe, expect, it } from 'vitest'

import { ScorecardBadge, TargetScorecardCard } from '@/components/ScorecardBadge'
import type { TargetScorecardResponse } from '@/lib/api'

const SAMPLE_SCORECARD: TargetScorecardResponse = {
  target_id: '00000000-0000-0000-0000-000000000001',
  scan_id: '00000000-0000-0000-0000-000000000002',
  score: 75,
  grade: 'C',
  open_findings: 2,
  severity_breakdown: { critical: 1, high: 0, medium: 0, low: 0 },
  deductions: { critical: 25, high: 0, medium: 0, low: 0, total: 25 },
  grade_cap: {
    applied: true,
    reason: 'Open Critical finding',
    maximum_grade: 'C',
  },
  calculated_at: '2026-12-23T10:00:00Z',
}

describe('ScorecardBadge', () => {
  it.each(['A', 'B', 'C', 'D', 'F'])('renders grade %s with data-grade attribute', (grade) => {
    render(<ScorecardBadge grade={grade} />)
    const el = screen.getByText(grade)
    expect(el).toBeInTheDocument()
    expect(el).toHaveAttribute('data-grade', grade)
  })
})

describe('TargetScorecardCard', () => {
  it('displays grade, score, cap notice, and toggles severity breakdown', async () => {
    const user = userEvent.setup()
    render(<TargetScorecardCard scorecard={SAMPLE_SCORECARD} />)

    expect(screen.getByText('C')).toBeInTheDocument()
    expect(screen.getByText('75')).toBeInTheDocument()
    expect(screen.getByText(/Capped at C/)).toBeInTheDocument()

    const toggle = screen.getByRole('button', { name: /severity breakdown/i })
    expect(toggle).toHaveAttribute('aria-expanded', 'false')

    await user.click(toggle)
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByText('-25 pts')).toBeInTheDocument()
  })
})
