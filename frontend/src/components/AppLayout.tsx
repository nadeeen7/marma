import {
  ChevronRight,
  Crosshair,
  FileText,
  GitCompareArrows,
  LayoutDashboard,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Repeat2,
  ScanSearch,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun,
} from 'lucide-react'
import { Fragment, useState } from 'react'
import { Link, Outlet, useLocation } from 'react-router-dom'

import logoSymbol from '@/assets/logo-marma-symbol.png'
import logoWordmark from '@/assets/logo-marma-wordmark.jpg'
import { useTheme } from '@/components/ThemeProvider'
import { cn } from '@/lib/utils'

interface NavItem {
  to: string
  label: string
  icon: typeof LayoutDashboard
  end?: boolean
}

const NAV_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: 'Overview',
    items: [{ to: '/', label: 'Dashboard', icon: LayoutDashboard, end: true }],
  },
  {
    title: 'Attack Surface',
    items: [
      { to: '/targets', label: 'Targets', icon: Crosshair },
      { to: '/scans', label: 'Scans', icon: ScanSearch },
      { to: '/findings', label: 'Findings', icon: ShieldAlert },
    ],
  },
  {
    title: 'Workbench',
    items: [
      { to: '/repeater', label: 'Repeater', icon: Repeat2 },
      { to: '/scans/compare', label: 'Compare Scans', icon: GitCompareArrows },
      { to: '/reports', label: 'Reports', icon: FileText },
    ],
  },
  {
    title: 'System',
    items: [{ to: '/settings', label: 'Settings', icon: Settings }],
  },
]

const ALL_NAV_ITEMS = NAV_GROUPS.flatMap((g) => g.items)

export function isNavItemActive(pathname: string, itemTo: string): boolean {
  if (itemTo === '/') return pathname === '/'
  if (itemTo === '/scans') {
    return (
      pathname === '/scans' ||
      (pathname.startsWith('/scans/') &&
        pathname !== '/scans/compare' &&
        !pathname.startsWith('/scans/compare/'))
    )
  }
  return pathname === itemTo || pathname.startsWith(`${itemTo}/`)
}

interface Crumb {
  label: string
  to?: string
}

function buildBreadcrumbs(pathname: string): Crumb[] {
  if (pathname === '/') {
    return []
  }

  const segments = pathname.split('/').filter(Boolean)
  const crumbs: Crumb[] = [{ label: 'Overview', to: '/' }]

  if (segments[0] === 'targets') {
    crumbs.push({ label: 'Targets', to: segments.length > 1 ? '/targets' : undefined })
    if (segments[1]) crumbs.push({ label: 'Target Detail' })
  } else if (segments[0] === 'scans') {
    crumbs.push({ label: 'Scans', to: segments.length > 1 ? '/scans' : undefined })
    if (segments[1] === 'new') crumbs.push({ label: 'New Scan' })
    else if (segments[1] === 'compare') crumbs.push({ label: 'Compare' })
    else if (segments[1]) crumbs.push({ label: 'Scan Detail' })
  } else if (segments[0] === 'findings') {
    crumbs.push({ label: 'Findings', to: segments.length > 1 ? '/findings' : undefined })
    if (segments[1]) crumbs.push({ label: 'Finding Detail' })
  } else if (segments[0] === 'repeater') {
    crumbs.push({ label: 'Repeater' })
  } else if (segments[0] === 'reports') {
    crumbs.push({ label: 'Reports' })
  } else if (segments[0] === 'settings') {
    crumbs.push({ label: 'Settings' })
  } else if (segments[0] === 'styleguide') {
    crumbs.push({ label: 'Styleguide' })
  }

  return crumbs
}

function MarmaSymbol({ className }: { className?: string }) {
  return (
    <img
      src={logoSymbol}
      alt="Marma M symbol"
      className={cn('size-9 shrink-0 rounded-md object-contain', className)}
    />
  )
}

export function AppLayout() {
  const { theme, setTheme } = useTheme()
  const { pathname } = useLocation()
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false)
  const breadcrumbs = buildBreadcrumbs(pathname)

  return (
    <div className="flex min-h-screen bg-background text-foreground">
      <aside
        className={cn(
          'sticky top-0 hidden h-screen shrink-0 flex-col overflow-hidden border-r border-sidebar-border bg-sidebar text-sidebar-foreground transition-[width] duration-200 md:flex',
          sidebarCollapsed ? 'w-16' : 'w-64',
        )}
      >
        <div
          className={cn(
            'flex h-14 shrink-0 items-center border-b border-sidebar-border',
            sidebarCollapsed ? 'justify-center px-2' : 'justify-between px-4',
          )}
        >
          <Link
            to="/"
            aria-label="Marma Dashboard"
            className="flex items-center justify-center rounded-md transition-opacity hover:opacity-90"
          >
            <MarmaSymbol className={sidebarCollapsed ? 'size-8' : 'size-9'} />
          </Link>
          {!sidebarCollapsed && (
            <button
              type="button"
              onClick={() => setSidebarCollapsed(true)}
              aria-label="Collapse sidebar"
              title="Collapse sidebar"
              className="inline-flex size-7 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-sidebar-accent/55 hover:text-sidebar-foreground"
            >
              <PanelLeftClose className="size-4" />
            </button>
          )}
        </div>

        {sidebarCollapsed && (
          <div className="flex shrink-0 justify-center border-b border-sidebar-border py-2">
            <button
              type="button"
              onClick={() => setSidebarCollapsed(false)}
              aria-label="Expand sidebar"
              title="Expand sidebar"
              className="inline-flex size-8 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-sidebar-accent/55 hover:text-sidebar-foreground"
            >
              <PanelLeftOpen className="size-4" />
            </button>
          </div>
        )}

        <nav
          className="min-h-0 flex-1 space-y-5 overflow-y-auto overscroll-contain p-3"
          aria-label="Main navigation"
        >
          {NAV_GROUPS.map((group) => (
            <div key={group.title} className="space-y-1">
              {!sidebarCollapsed && (
                <p className="px-3 text-[10px] font-semibold tracking-wider text-muted-foreground/80 uppercase">
                  {group.title}
                </p>
              )}
              {group.items.map(({ to, label, icon: Icon }) => {
                const isActive = isNavItemActive(pathname, to)
                return (
                  <Link
                    key={to}
                    to={to}
                    aria-current={isActive ? 'page' : undefined}
                    title={sidebarCollapsed ? label : undefined}
                    aria-label={label}
                    className={cn(
                      'group relative flex items-center rounded-lg py-1.5 text-sm font-medium transition-all duration-150',
                      sidebarCollapsed ? 'justify-center px-2' : 'gap-2.5 px-2.5',
                      isActive
                        ? 'bg-sidebar-accent text-sidebar-accent-foreground shadow-xs'
                        : 'text-muted-foreground hover:bg-sidebar-accent/55 hover:text-sidebar-foreground',
                    )}
                  >
                    <span
                      className={cn(
                        'absolute top-1.5 bottom-1.5 left-0 w-0.5 rounded-r-full transition-opacity duration-150',
                        isActive ? 'bg-primary opacity-100' : 'opacity-0',
                      )}
                    />
                    <span
                      className={cn(
                        'flex shrink-0 items-center justify-center rounded-md p-1 transition-colors duration-150',
                        isActive
                          ? 'bg-primary/15 text-primary'
                          : 'text-muted-foreground group-hover:text-sidebar-foreground',
                      )}
                    >
                      <Icon className="size-[18px]" strokeWidth={1.75} />
                    </span>
                    {!sidebarCollapsed && <span className="truncate">{label}</span>}
                  </Link>
                )
              })}
            </div>
          ))}
        </nav>

        <div className="shrink-0 border-t border-sidebar-border p-3">
          <div
            title={sidebarCollapsed ? 'Local & Authorized Only' : undefined}
            className={cn(
              'flex items-center rounded-lg border border-border/70 bg-card/50 py-2 text-[11px] text-muted-foreground',
              sidebarCollapsed ? 'justify-center px-2' : 'gap-2 px-3',
            )}
          >
            <ShieldCheck className="size-3.5 shrink-0 text-primary" />
            {!sidebarCollapsed && <span className="truncate">Local &amp; Authorized Only</span>}
          </div>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-3 border-b border-border bg-card/80 px-4 backdrop-blur-md md:px-6">
          <div className="flex min-w-0 items-center gap-2">
            <Link to="/" className="flex items-center gap-2 md:hidden" aria-label="Marma Dashboard">
              <MarmaSymbol className="size-8" />
            </Link>
            {breadcrumbs.length === 0 ? (
              <span className="text-xs font-medium tracking-wide text-muted-foreground uppercase">
                Marma &middot; API Security Workbench
              </span>
            ) : (
              <nav aria-label="Breadcrumb" className="flex min-w-0 items-center gap-1.5 text-sm">
                {breadcrumbs.map((crumb, idx) => (
                  <Fragment key={`${crumb.label}-${idx}`}>
                    {idx > 0 && (
                      <ChevronRight className="size-3.5 shrink-0 text-muted-foreground" />
                    )}
                    {crumb.to ? (
                      <Link
                        to={crumb.to}
                        className="truncate text-muted-foreground transition-colors hover:text-foreground"
                      >
                        {crumb.label}
                      </Link>
                    ) : (
                      <span className="truncate font-medium text-foreground">{crumb.label}</span>
                    )}
                  </Fragment>
                ))}
              </nav>
            )}
          </div>

          <div className="flex items-center gap-2">
            <span className="hidden items-center gap-1.5 rounded-md border border-border bg-muted/50 px-2.5 py-1 font-mono text-[11px] text-muted-foreground lg:inline-flex">
              <span className="size-1.5 rounded-full bg-primary" />
              Local Workspace
            </span>
            <div
              role="group"
              aria-label="Theme switcher"
              className="inline-flex items-center rounded-lg border border-border bg-surface-recessed p-0.5"
            >
              <button
                type="button"
                onClick={() => setTheme('dark')}
                aria-pressed={theme === 'dark'}
                aria-label={theme === 'dark' ? 'Dark theme active' : 'Switch to dark theme'}
                className={cn(
                  'inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium transition-colors',
                  theme === 'dark'
                    ? 'bg-card text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                <Moon className="size-3.5" />
                <span>Dark</span>
              </button>
              <button
                type="button"
                onClick={() => setTheme('light')}
                aria-pressed={theme === 'light'}
                aria-label={theme === 'light' ? 'Light theme active' : 'Switch to light theme'}
                className={cn(
                  'inline-flex items-center gap-1 rounded-md px-2 py-1 text-xs font-medium transition-colors',
                  theme === 'light'
                    ? 'bg-card text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                <Sun className="size-3.5" />
                <span>Light</span>
              </button>
            </div>
          </div>
        </header>

        <nav
          aria-label="Mobile navigation"
          className="flex gap-1 overflow-x-auto border-b border-border bg-sidebar px-3 py-2 md:hidden"
        >
          {ALL_NAV_ITEMS.map(({ to, label, icon: Icon }) => {
            const isActive = isNavItemActive(pathname, to)
            return (
              <Link
                key={to}
                to={to}
                aria-current={isActive ? 'page' : undefined}
                className={cn(
                  'inline-flex shrink-0 items-center gap-1.5 rounded-md px-2.5 py-1.5 text-xs font-medium transition-colors',
                  isActive
                    ? 'bg-sidebar-accent text-sidebar-accent-foreground'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                <Icon className={cn('size-4', isActive ? 'text-primary' : '')} strokeWidth={1.75} />
                <span>{label}</span>
              </Link>
            )
          })}
        </nav>

        <main className="flex-1 p-8">
          <Outlet />
        </main>

        <footer className="border-t border-border bg-card/60 px-4 py-4 md:px-6">
          <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4">
            <Link to="/" className="flex items-center gap-3">
              <img
                src={logoWordmark}
                alt="MARMA — Beyond Every Endpoint"
                className="size-12 shrink-0 rounded-lg border border-border/70 object-contain"
              />
              <span className="text-xs text-muted-foreground">
                API Security Assessment Framework
              </span>
            </Link>
            <p className="font-mono text-[11px] text-muted-foreground">
              Authorized testing only &middot; Local workspace
            </p>
          </div>
        </footer>
      </div>
    </div>
  )
}
