export type DiffLineKind = 'same' | 'added' | 'removed'

export interface DiffLine {
  kind: DiffLineKind
  text: string
  lineNumberA: number | null
  lineNumberB: number | null
}

function prettyLines(input: string | null | undefined): string[] {
  if (!input) return []
  const trimmed = input.trim()
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      return JSON.stringify(JSON.parse(trimmed), null, 2).split('\n')
    } catch {
      // Fall back to raw lines.
    }
  }
  return input.split('\n')
}

/**
 * Simple LCS-based line diff comparing baseline response text (A) against
 * candidate/finding response text (B).
 */
export function computeLineDiff(
  baselineText: string | null | undefined,
  candidateText: string | null | undefined,
): DiffLine[] {
  const a = prettyLines(baselineText)
  const b = prettyLines(candidateText)

  if (a.length === 0 && b.length === 0) return []

  // Guard against very large bodies to keep rendering responsive.
  if (a.length > 400 || b.length > 400) {
    const out: DiffLine[] = []
    const maxLen = Math.max(a.length, b.length)
    for (let i = 0; i < maxLen; i++) {
      if (i < a.length && i < b.length && a[i] === b[i]) {
        out.push({ kind: 'same', text: a[i], lineNumberA: i + 1, lineNumberB: i + 1 })
      } else {
        if (i < a.length) {
          out.push({ kind: 'removed', text: a[i], lineNumberA: i + 1, lineNumberB: null })
        }
        if (i < b.length) {
          out.push({ kind: 'added', text: b[i], lineNumberA: null, lineNumberB: i + 1 })
        }
      }
    }
    return out
  }

  const m = a.length
  const n = b.length
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0))

  for (let i = m - 1; i >= 0; i--) {
    for (let j = n - 1; j >= 0; j--) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1])
      }
    }
  }

  const result: DiffLine[] = []
  let i = 0
  let j = 0
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      result.push({ kind: 'same', text: a[i], lineNumberA: i + 1, lineNumberB: j + 1 })
      i++
      j++
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      result.push({ kind: 'removed', text: a[i], lineNumberA: i + 1, lineNumberB: null })
      i++
    } else {
      result.push({ kind: 'added', text: b[j], lineNumberA: null, lineNumberB: j + 1 })
      j++
    }
  }
  while (i < m) {
    result.push({ kind: 'removed', text: a[i], lineNumberA: i + 1, lineNumberB: null })
    i++
  }
  while (j < n) {
    result.push({ kind: 'added', text: b[j], lineNumberA: null, lineNumberB: j + 1 })
    j++
  }
  return result
}
