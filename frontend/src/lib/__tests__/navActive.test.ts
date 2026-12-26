import { describe, expect, it } from 'vitest'

import { isNavItemActive } from '@/components/AppLayout'

describe('isNavItemActive', () => {
  it('matches Dashboard only on exact root path', () => {
    expect(isNavItemActive('/', '/')).toBe(true)
    expect(isNavItemActive('/targets', '/')).toBe(false)
    expect(isNavItemActive('/scans/compare', '/')).toBe(false)
  })

  it('does not highlight Scans when on Compare Scans', () => {
    expect(isNavItemActive('/scans/compare', '/scans')).toBe(false)
    expect(isNavItemActive('/scans/compare', '/scans/compare')).toBe(true)
  })

  it('keeps parent nav item active for detail and creation sub-routes', () => {
    expect(isNavItemActive('/scans', '/scans')).toBe(true)
    expect(isNavItemActive('/scans/new', '/scans')).toBe(true)
    expect(isNavItemActive('/scans/abc-123', '/scans')).toBe(true)
    expect(isNavItemActive('/targets/t-1', '/targets')).toBe(true)
    expect(isNavItemActive('/findings/f-1', '/findings')).toBe(true)
  })
})
