import { useCallback, useEffect, useState } from 'react'
import { Route, Routes, useLocation } from 'react-router-dom'
import Layout, { type WorkflowStage } from './components/Layout'
import { api, type AuthStatusResponse } from './lib/api'
import Dashboard from './pages/Dashboard'
import NewAnalysis from './pages/NewAnalysis'
import Analyses from './pages/Analyses'
import AnalysisDetail from './pages/AnalysisDetail'
import AdversaryLab from './pages/AdversaryLab'
import Benchmarks from './pages/Benchmarks'
import BenchmarkDetail from './pages/BenchmarkDetail'
import Datasets from './pages/Datasets'
import NotFound from './pages/NotFound'
import References from './pages/References'
import Settings from './pages/Settings'

function getActiveStage(pathname: string): WorkflowStage | undefined {
  if (pathname.startsWith('/analyses/new') || pathname.startsWith('/datasets')) return 1
  if (pathname.startsWith('/adversary') || pathname.startsWith('/benchmarks')) return 2
  if (pathname.startsWith('/analyses')) return 3
  return undefined
}

export default function App() {
  const location = useLocation()
  const [health, setHealth] = useState<any>(null)
  const [auth, setAuth] = useState<AuthStatusResponse | null>(null)
  const [loginOpen, setLoginOpen] = useState(false)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [loginError, setLoginError] = useState('')
  const [loggingIn, setLoggingIn] = useState(false)

  const refreshSystemStatus = useCallback(async () => {
    const [hRes, aRes] = await Promise.allSettled([api.health(), api.authStatus()])
    if (hRes.status === 'fulfilled') setHealth(hRes.value.data)
    if (aRes.status === 'fulfilled') setAuth(aRes.value.data)
  }, [])

  useEffect(() => {
    refreshSystemStatus()
    const timer = window.setInterval(refreshSystemStatus, 30000)
    return () => window.clearInterval(timer)
  }, [refreshSystemStatus])

  const authRequiredGate = Boolean(auth?.auth_enabled && !auth?.authenticated)
  const showLoginModal = authRequiredGate || loginOpen

  useEffect(() => {
    if (!loginOpen || authRequiredGate) return
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') setLoginOpen(false)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [loginOpen, authRequiredGate])

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault()
    setLoginError('')
    setLoggingIn(true)
    try {
      await api.login(username.trim(), password)
      setPassword('')
      setLoginOpen(false)
      await refreshSystemStatus()
    } catch (err: any) {
      setLoginError(err?.message || 'Sign-in failed.')
    } finally {
      setLoggingIn(false)
    }
  }

  async function handleLogout() {
    try {
      await api.logout()
    } finally {
      await refreshSystemStatus()
    }
  }

  const headerActions = auth?.auth_enabled ? (
    auth.authenticated && auth.user ? (
      <div className="row" style={{ gap: 8 }}>
        <span className="pill info" title={`Signed in as ${auth.user.email} (${auth.user.role})`}>
          {auth.user.display_name || auth.user.email}
        </span>
        <button type="button" className="btn sm ghost" onClick={handleLogout}>
          Sign out
        </button>
      </div>
    ) : (
      <button type="button" className="btn sm primary" onClick={() => setLoginOpen(true)}>
        Sign in
      </button>
    )
  ) : null

  return (
    <>
      <Layout
        activeStage={getActiveStage(location.pathname)}
        health={health}
        auth={auth}
        headerActions={headerActions}
      >
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route path="/analyses/new" element={<NewAnalysis />} />
          <Route path="/analyses" element={<Analyses />} />
          <Route path="/analyses/:id" element={<AnalysisDetail />} />
          <Route path="/adversary" element={<AdversaryLab />} />
          <Route path="/benchmarks" element={<Benchmarks />} />
          <Route path="/benchmarks/:id" element={<BenchmarkDetail />} />
          <Route path="/benchmarks/runs/:id" element={<BenchmarkDetail />} />
          <Route path="/datasets" element={<Datasets />} />
          <Route path="/references" element={<References />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<NotFound />} />
        </Routes>
      </Layout>

      {showLoginModal && (
        <div
          className="modal-backdrop"
          onClick={() => {
            if (!authRequiredGate) setLoginOpen(false)
          }}
        >
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="login-modal-title"
            style={{ maxWidth: 440 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="spread" style={{ marginBottom: 12 }}>
              <div>
                <h2 id="login-modal-title" className="section-title" style={{ margin: 0 }}>
                  SOCProof Workspace Sign-In
                </h2>
                <p className="card-sub">
                  {authRequiredGate
                    ? 'Authentication is enabled on this server. Sign in to access analyses and stress-tests.'
                    : 'Sign in with your analyst credentials.'}
                </p>
              </div>
              {!authRequiredGate && (
                <button type="button" className="btn sm ghost" onClick={() => setLoginOpen(false)} aria-label="Close sign-in dialog">
                  ✕
                </button>
              )}
            </div>

            <form onSubmit={handleLogin}>
              <div className="field">
                <label htmlFor="login-email">Email / Username</label>
                <input
                  id="login-email"
                  type="text"
                  className="input"
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="analyst@socproof.local"
                  required
                />
              </div>
              <div className="field">
                <label htmlFor="login-password">Password</label>
                <input
                  id="login-password"
                  type="password"
                  className="input"
                  autoComplete="current-password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••"
                  required
                />
              </div>

              {loginError && (
                <div className="notice bad" style={{ marginBottom: 12 }}>
                  {loginError}
                </div>
              )}

              <div className="row" style={{ justifyContent: 'flex-end' }}>
                {!authRequiredGate && (
                  <button type="button" className="btn ghost" onClick={() => setLoginOpen(false)}>
                    Cancel
                  </button>
                )}
                <button type="submit" className="btn primary" disabled={loggingIn}>
                  {loggingIn ? 'Signing in...' : 'Sign in'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  )
}
