import { describe, expect, it } from 'vitest'

import { computeLineDiff } from '@/lib/diff'

describe('computeLineDiff', () => {
  it('returns identical same lines when JSON bodies match', () => {
    const lines = computeLineDiff('{"id":1,"owner":"alice"}', '{"id": 1, "owner": "alice"}')
    expect(lines.length).toBeGreaterThan(0)
    expect(lines.every((l) => l.kind === 'same')).toBe(true)
  })

  it('detects added and removed lines between different JSON responses', () => {
    const lines = computeLineDiff(
      '{"id": 1, "owner": "alice"}',
      '{"id": 1, "owner": "bob", "leaked": true}',
    )
    expect(lines.some((l) => l.kind === 'removed' && l.text.includes('alice'))).toBe(true)
    expect(lines.some((l) => l.kind === 'added' && l.text.includes('bob'))).toBe(true)
    expect(lines.some((l) => l.kind === 'added' && l.text.includes('leaked'))).toBe(true)
  })

  it('returns empty array when both inputs are empty', () => {
    expect(computeLineDiff(null, '')).toEqual([])
  })
})
