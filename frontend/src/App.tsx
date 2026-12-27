import { useCallback, useEffect, useState } from 'react'
import { Route, Routes, useLocation } from 'react-router-dom'
import Layout, { type WorkflowStage } from './components/Layout'
import { BrandMark } from './components/BrandLogo'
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
  const [authMode, setAuthMode] = useState<'signin' | 'signup'>('signin')
  const [username, setUsername] = useState('')
  const [displayName, setDisplayName] = useState('')
  const [password, setPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [showPassword, setShowPassword] = useState(false)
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

  const authRequiredGate = false
  const showLoginModal = loginOpen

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
    if (!username.trim()) {
      setLoginError('Please enter your email address.')
      return
    }
    if (authMode === 'signup') {
      if (!displayName.trim()) {
        setLoginError('Please enter your name.')
        return
      }
      if (password.length < 8) {
        setLoginError('Password must be at least 8 characters long.')
        return
      }
      if (password !== confirmPassword) {
        setLoginError('Passwords do not match.')
        return
      }
    }
    setLoggingIn(true)
    try {
      let loginRes: any
      if (authMode === 'signup') {
        await api.register(username.trim(), displayName.trim(), password)
        loginRes = await api.login(username.trim(), password)
      } else {
        loginRes = await api.login(username.trim(), password)
      }
      if (loginRes?.data?.user) {
        setAuth((prev) => ({
          authenticated: true,
          auth_enabled: Boolean(prev?.auth_enabled),
          user: loginRes.data.user,
        }))
      }
      setPassword('')
      setConfirmPassword('')
      setDisplayName('')
      setLoginOpen(false)
      await refreshSystemStatus()
    } catch (err: any) {
      setLoginError(err?.message || (authMode === 'signup' ? 'Sign-up failed.' : 'Sign-in failed.'))
    } finally {
      setLoggingIn(false)
    }
  }

  async function handleLogout() {
    setAuth((prev) => ({
      authenticated: false,
      auth_enabled: Boolean(prev?.auth_enabled),
      user: null,
    }))
    try {
      await api.logout()
    } catch {
      // Ignore network errors during logout; local session state is already cleared.
    } finally {
      await refreshSystemStatus()
    }
  }

  const isRealUser = Boolean(auth?.authenticated && auth?.user && auth.user.id !== 'local-analyst')
  const headerActions = isRealUser && auth?.user ? (
      <div className="row" style={{ gap: 8 }}>
        <span className="pill info" title={`Signed in as ${auth.user.email} (${auth.user.role})`}>
          {auth.user.display_name || auth.user.email}
        </span>
        <button type="button" className="btn sm ghost" onClick={handleLogout}>
          Sign out
        </button>
      </div>
    ) : (
      <div className="row" style={{ gap: 8 }}>
        <button
          type="button"
          className="btn sm ghost"
          onClick={() => {
            setAuthMode('signup')
            setLoginError('')
            setLoginOpen(true)
          }}
        >
          Sign up
        </button>
        <button
          type="button"
          className="btn sm primary"
          onClick={() => {
            setAuthMode('signin')
            setLoginError('')
            setLoginOpen(true)
          }}
        >
          Sign in
        </button>
      </div>
    )

  return (
    <>
      <Layout
        activeStage={getActiveStage(location.pathname)}
        health={health}
        auth={auth}
        headerActions={headerActions}
      >
        <div style={{ marginBottom: auth?.auth_enabled && !isRealUser ? 0 : undefined }}>
          {auth?.auth_enabled && !isRealUser && (
            <div className="notice info spread no-print" style={{ marginBottom: 16 }}>
              <div>
                <strong>Authentication is enabled on this workspace.</strong> Sign in or create an account to view saved benchmarks and run live verifications.
              </div>
              <div className="row" style={{ gap: 8 }}>
                <button
                  type="button"
                  className="btn sm primary"
                  onClick={() => {
                    setAuthMode('signin')
                    setUsername('demo@socproof.local')
                    setPassword('socproof-demo-2026')
                    setLoginError('')
                    setLoginOpen(true)
                  }}
                >
                  Demo Sign-In
                </button>
              </div>
            </div>
          )}
        </div>
        <Routes key={auth?.user?.id || (auth?.authenticated ? 'authed' : 'anon')}>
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
              <div className="row" style={{ gap: 10, alignItems: 'center' }}>
                <BrandMark size={30} />
                <div>
                  <h2 id="login-modal-title" className="section-title" style={{ margin: 0 }}>
                    {authMode === 'signin' ? 'Sign in to SOCProof' : 'Create your SOCProof account'}
                  </h2>
                  <p className="card-sub">
                    {authMode === 'signin'
                      ? 'Enter your email and password to access your workspace.'
                      : 'Register a new analyst account to save analyses and run tests.'}
                  </p>
                </div>
              </div>
              {!authRequiredGate && (
                <button type="button" className="btn sm ghost" onClick={() => setLoginOpen(false)} aria-label="Close authentication dialog">
                  ✕
                </button>
              )}
            </div>

            <div className="tabs" role="tablist" aria-label="Authentication mode" style={{ marginBottom: 14 }}>
              <button
                type="button"
                role="tab"
                aria-selected={authMode === 'signin'}
                className={`tab ${authMode === 'signin' ? 'active' : ''}`}
                onClick={() => {
                  setAuthMode('signin')
                  setLoginError('')
                }}
              >
                Sign in
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={authMode === 'signup'}
                className={`tab ${authMode === 'signup' ? 'active' : ''}`}
                onClick={() => {
                  setAuthMode('signup')
                  setLoginError('')
                }}
              >
                Create account
              </button>
            </div>

            <form onSubmit={handleLogin}>
              {authMode === 'signup' && (
                <div className="field">
                  <label htmlFor="signup-name">Full Name</label>
                  <input
                    id="signup-name"
                    type="text"
                    className="input"
                    autoComplete="name"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Alex Rivera"
                    required
                  />
                </div>
              )}

              <div className="field">
                <label htmlFor="login-email">Email</label>
                <input
                  id="login-email"
                  type="email"
                  className="input"
                  autoComplete="email"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="analyst@socproof.local"
                  required
                />
              </div>

              <div className="field">
                <div className="spread">
                  <label htmlFor="login-password">Password</label>
                  <button
                    type="button"
                    className="btn sm ghost"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                  >
                    {showPassword ? 'Hide' : 'Show'}
                  </button>
                </div>
                <input
                  id="login-password"
                  type={showPassword ? 'text' : 'password'}
                  className="input"
                  autoComplete={authMode === 'signin' ? 'current-password' : 'new-password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={authMode === 'signup' ? 'At least 8 characters' : '••••••••'}
                  required
                />
              </div>

              {authMode === 'signup' && (
                <div className="field">
                  <label htmlFor="signup-confirm">Confirm Password</label>
                  <input
                    id="signup-confirm"
                    type={showPassword ? 'text' : 'password'}
                    className="input"
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Re-enter your password"
                    required
                  />
                </div>
              )}

              {loginError && (
                <div className="notice bad" style={{ marginBottom: 12 }}>
                  {loginError}
                </div>
              )}

              <div className="row" style={{ justifyContent: 'space-between', alignItems: 'center', width: '100%' }}>
                {authMode === 'signin' ? (
                  <button
                    type="button"
                    className="btn sm ghost"
                    onClick={() => {
                      setUsername('demo@socproof.local')
                      setPassword('socproof-demo-2026')
                      setLoginError('')
                    }}
                  >
                    Fill Demo Account
                  </button>
                ) : (
                  <span />
                )}
                <div className="row" style={{ gap: 8 }}>
                  {!authRequiredGate && (
                    <button type="button" className="btn ghost" onClick={() => setLoginOpen(false)}>
                      Cancel
                    </button>
                  )}
                  <button type="submit" className="btn primary" disabled={loggingIn}>
                    {loggingIn
                      ? authMode === 'signup'
                        ? 'Creating account...'
                        : 'Signing in...'
                      : authMode === 'signup'
                        ? 'Create account'
                        : 'Sign in'}
                  </button>
                </div>
              </div>
            </form>
          </div>
        </div>
      )}
    </>
  )
}
