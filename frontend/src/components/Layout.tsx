import { useEffect, useState, type ReactNode } from 'react'
import { NavLink, useLocation } from 'react-router-dom'
import { api, type AuthStatusResponse } from '../lib/api'
import { ThemeToggle } from './ThemeToggle'

export type NavItem = {
  to: string
  label: string
  badge?: string
  end?: boolean
}

export type NavSection = {
  title: string
  items: NavItem[]
}

export type WorkflowStage = 1 | 2 | 3 | 4

export type LayoutProps = {
  children: ReactNode
  title?: string
  subtitle?: string
  navSections?: NavSection[]
  activeStage?: WorkflowStage
  showWorkflow?: boolean
  health?: any
  auth?: AuthStatusResponse | null
  headerActions?: ReactNode
}

export const DEFAULT_NAV_SECTIONS: NavSection[] = [
  {
    title: 'Workspace',
    items: [
      { to: '/', label: 'Overview', end: true },
      { to: '/analyses/new', label: 'New Analysis' },
      { to: '/analyses', label: 'Analyses', end: true },
    ],
  },
  {
    title: 'Stress-Test & Eval',
    items: [
      { to: '/adversary', label: 'Adversary Stress-Test' },
      { to: '/benchmarks', label: 'Benchmarks' },
      { to: '/datasets', label: 'Datasets' },
    ],
  },
  {
    title: 'Governance',
    items: [
      { to: '/references', label: 'Reference Versions' },
      { to: '/settings', label: 'Settings' },
    ],
  },
]

const WORKFLOW_STAGES: Array<{ stage: WorkflowStage; title: string; sub: string }> = [
  { stage: 1, title: '1. Ingest', sub: 'Normalize & redact telemetry' },
  { stage: 2, title: '2. Stress-Test', sub: 'Adversarial & multilingual probes' },
  { stage: 3, title: '3. Verify & Proof', sub: 'Claim-by-claim + TRAIL trace' },
  { stage: 4, title: '4. Remediate & Re-Verify', sub: 'Patch & confirm Go/No-Go' },
]

function inferStageFromPath(pathname: string): WorkflowStage | undefined {
  if (pathname.startsWith('/analyses/new') || pathname.startsWith('/datasets')) return 1
  if (pathname.startsWith('/adversary') || pathname.startsWith('/benchmarks')) return 2
  if (pathname.startsWith('/analyses')) return 3
  return undefined
}

/**
 * Polished AppShell with organized navigation sections (Workspace, Stress-Test & Eval, Governance),
 * 4-stage closed-loop workflow indicator, ThemeToggle, live provider/auth status pill,
 * and accessible mobile menu drawer.
 */
export function Layout({
  children,
  title = 'Security Investigation Verifier',
  subtitle = 'Check whether AI-generated security reports match real log evidence and MITRE ATT&CK.',
  navSections = DEFAULT_NAV_SECTIONS,
  activeStage,
  showWorkflow = true,
  health: propHealth,
  auth: propAuth,
  headerActions,
}: LayoutProps) {
  const location = useLocation()
  const [mobileOpen, setMobileOpen] = useState(false)
  const [health, setHealth] = useState<any>(propHealth ?? null)
  const [auth, setAuth] = useState<AuthStatusResponse | null>(propAuth ?? null)

  useEffect(() => {
    if (propHealth !== undefined) {
      setHealth(propHealth)
      return
    }
    api.health().then((r) => setHealth(r.data)).catch(() => {})
  }, [propHealth])

  useEffect(() => {
    if (propAuth !== undefined) {
      setAuth(propAuth)
      return
    }
    api.authStatus().then((r) => setAuth(r.data)).catch(() => {})
  }, [propAuth])

  useEffect(() => {
    setMobileOpen(false)
  }, [location.pathname])

  useEffect(() => {
    if (!mobileOpen) return
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') setMobileOpen(false)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [mobileOpen])

  const mode = health?.model_provider?.mode || 'mock'
  const modelName = health?.model_provider?.model_name || 'mock-soc-analyst-v1'
  const resolvedStage = activeStage ?? inferStageFromPath(location.pathname)

  return (
    <div className="app">
      {mobileOpen && (
        <div
          className="mobile-nav-backdrop no-print"
          onClick={() => setMobileOpen(false)}
          aria-hidden="true"
        />
      )}

      <aside
        id="socproof-sidebar"
        className={`sidebar no-print ${mobileOpen ? 'open' : ''}`}
        aria-label="Primary Navigation"
      >
        <div className="spread">
          <div className="brand">
            <div className="brand-mark" aria-hidden="true">
              <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2">
                <path d="M12 2L4 5.5v6.2c0 5.3 3.4 10.1 8 11.3 4.6-1.2 8-6 8-11.3V5.5L12 2z" />
                <polyline points="8.5 12.2 11 14.7 15.8 9.8" />
              </svg>
            </div>
            <div>
              <div className="brand-name">SOCProof</div>
              <div className="brand-sub">Evidence-first AI verification</div>
            </div>
          </div>
          {mobileOpen && (
            <button
              type="button"
              className="btn sm ghost"
              onClick={() => setMobileOpen(false)}
              aria-label="Close navigation menu"
            >
              ✕
            </button>
          )}
        </div>

        <nav className="stack" style={{ gap: 16 }}>
          {navSections.map((section) => (
            <div key={section.title} className="sidebar-section">
              <div className="sidebar-section-label">{section.title}</div>
              <div className="nav">
                {section.items.map((item) => (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    end={item.end ?? item.to === '/'}
                    className={({ isActive }) => `nav-link${isActive ? ' active' : ''}`}
                  >
                    <span className="nav-dot" aria-hidden="true" />
                    <span>{item.label}</span>
                    {item.badge && <span className="nav-badge">{item.badge}</span>}
                  </NavLink>
                ))}
              </div>
            </div>
          ))}
        </nav>

        <div className="sidebar-foot">
          <div className="spread">
            <span className="muted small" style={{ fontWeight: 600 }}>Verifier Workspace</span>
            {auth?.user && (
              <span className="pill neutral" style={{ padding: '2px 8px', fontSize: 11 }}>
                {auth.user.display_name || auth.user.email}
              </span>
            )}
          </div>
          <div className="muted small" style={{ marginTop: 6 }}>
            {mode === 'live' ? `Live: ${modelName}` : 'Simulated mock mode • Local'}
          </div>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div className="topbar-left">
            <button
              type="button"
              className="mobile-menu-btn no-print"
              onClick={() => setMobileOpen((v) => !v)}
              aria-expanded={mobileOpen}
              aria-controls="socproof-sidebar"
              aria-label="Toggle navigation menu"
            >
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
                <line x1="3" y1="6" x2="21" y2="6" />
                <line x1="3" y1="12" x2="21" y2="12" />
                <line x1="3" y1="18" x2="21" y2="18" />
              </svg>
            </button>
            <div>
              <div className="topbar-title">{title}</div>
              <div className="topbar-sub">{subtitle}</div>
            </div>
          </div>

          <div className="topbar-actions no-print">
            {headerActions}
            <ThemeToggle />
            <span
              className={mode === 'live' ? 'provenance-live' : 'provenance-sim'}
              title={mode === 'live' ? `Connected to live provider: ${modelName}` : 'Deterministic local mock mode'}
            >
              {mode === 'live' ? `LIVE PROVIDER (${modelName})` : 'SIMULATED MODE — NOT A LIVE MODEL'}
            </span>
          </div>
        </header>

        {showWorkflow && (
          <div className="workflow-bar no-print" aria-label="SOCProof Closed-Loop Workflow">
            {WORKFLOW_STAGES.map((ws) => {
              const isActive = resolvedStage === ws.stage
              const isDone = resolvedStage !== undefined && ws.stage < resolvedStage
              return (
                <div
                  key={ws.stage}
                  className={`workflow-step ${isActive ? 'active' : ''} ${isDone ? 'done' : ''}`.trim()}
                  aria-current={isActive ? 'step' : undefined}
                >
                  <span className="workflow-step-num" aria-hidden="true">
                    {isDone ? '✓' : ws.stage}
                  </span>
                  <div>
                    <div className="workflow-step-title">{ws.title}</div>
                    <div className="workflow-step-sub">{ws.sub}</div>
                  </div>
                </div>
              )
            })}
          </div>
        )}

        <div className="content">{children}</div>

        <footer className="app-footer no-print" aria-label="Application footer">
          <div className="app-footer-inner">
            <div className="app-footer-brand">
              <div className="app-footer-title">SOCProof</div>
              <p className="app-footer-desc">
                Evidence-first verification, adversarial stress-testing, and safe remediation review for GenAI SOC investigations.
              </p>
            </div>
            <div className="app-footer-cols">
              <div className="app-footer-col">
                <div className="app-footer-heading">Workspace</div>
                <NavLink to="/" end>Overview</NavLink>
                <NavLink to="/analyses/new">New Analysis</NavLink>
                <NavLink to="/analyses" end>Analyses</NavLink>
              </div>
              <div className="app-footer-col">
                <div className="app-footer-heading">Evaluation</div>
                <NavLink to="/adversary">Adversary Lab</NavLink>
                <NavLink to="/benchmarks">Benchmarks</NavLink>
                <NavLink to="/datasets">Datasets</NavLink>
              </div>
              <div className="app-footer-col">
                <div className="app-footer-heading">Resources</div>
                <NavLink to="/references">ATT&amp;CK Reference</NavLink>
                <NavLink to="/settings">Settings</NavLink>
                <a href="https://github.com/rajat552/SOCProof" target="_blank" rel="noreferrer">GitHub Repository</a>
              </div>
            </div>
          </div>
          <div className="app-footer-bottom">
            <span>MITRE ATT&amp;CK v20.1 • MITRE ATLAS • Human-in-the-loop verification (no autonomous remediation)</span>
          </div>
        </footer>

        <nav className="mobile-bottom-nav no-print" aria-label="Mobile quick navigation">
          <NavLink to="/" end className={({ isActive }) => `mobile-bottom-item ${isActive ? 'active' : ''}`}>
            <span className="mobile-bottom-icon" aria-hidden="true">◎</span>
            <span>Overview</span>
          </NavLink>
          <NavLink to="/analyses/new" className={({ isActive }) => `mobile-bottom-item ${isActive ? 'active' : ''}`}>
            <span className="mobile-bottom-icon" aria-hidden="true">＋</span>
            <span>New</span>
          </NavLink>
          <NavLink to="/adversary" className={({ isActive }) => `mobile-bottom-item ${isActive ? 'active' : ''}`}>
            <span className="mobile-bottom-icon" aria-hidden="true">⚡</span>
            <span>Adversary</span>
          </NavLink>
          <NavLink to="/benchmarks" className={({ isActive }) => `mobile-bottom-item ${isActive ? 'active' : ''}`}>
            <span className="mobile-bottom-icon" aria-hidden="true">▤</span>
            <span>Benchmarks</span>
          </NavLink>
          <button
            type="button"
            className="mobile-bottom-item"
            onClick={() => setMobileOpen((v) => !v)}
            aria-label="Open full navigation menu"
          >
            <span className="mobile-bottom-icon" aria-hidden="true">☰</span>
            <span>Menu</span>
          </button>
        </nav>
      </main>
    </div>
  )
}

export default Layout
