import { useEffect, useState } from 'react'
import { NavLink, Route, Routes } from 'react-router-dom'
import Dashboard from './pages/Dashboard'
import NewAnalysis from './pages/NewAnalysis'
import Analyses from './pages/Analyses'
import AnalysisDetail from './pages/AnalysisDetail'
import Benchmarks from './pages/Benchmarks'
import BenchmarkDetail from './pages/BenchmarkDetail'
import References from './pages/References'
import Settings from './pages/Settings'
import { api } from './lib/api'

const nav = [
  { to: '/', label: 'Overview' },
  { to: '/analyses/new', label: 'New Analysis' },
  { to: '/analyses', label: 'Analyses' },
  { to: '/benchmarks', label: 'Benchmarks' },
  { to: '/references', label: 'Reference Versions' },
  { to: '/settings', label: 'Settings' },
]

export default function App() {
  const [health, setHealth] = useState<any>(null)

  useEffect(() => {
    api.health().then((r) => setHealth(r.data)).catch(() => {})
  }, [])

  const mode = health?.model_provider?.mode || 'mock'
  const modelName = health?.model_provider?.model_name || 'mock-soc-analyst-v1'

  return (
    <div className="app">
      <aside className="sidebar" aria-label="Primary Navigation">
        <div className="brand">
          <div className="brand-mark">SP</div>
          <div>
            <div className="brand-name">SOCProof</div>
            <div className="brand-sub">Evidence-first AI verification</div>
          </div>
        </div>
        <nav className="nav">
          {nav.map((n) => (
            <NavLink key={n.to} to={n.to} end={n.to === '/'} className={({ isActive }) => 'nav-link' + (isActive ? ' active' : '')}>
              <span className="nav-dot" aria-hidden="true" />
              {n.label}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="muted small">Verifier workspace</div>
          <div className="muted small" style={{ marginTop: 4 }}>
            {mode === 'live' ? `Live: ${modelName}` : 'Simulated mock mode • Local'}
          </div>
        </div>
      </aside>
      <main className="main">
        <header className="topbar">
          <div>
            <div className="topbar-title">Security Investigation Verifier</div>
            <div className="topbar-sub">Validate AI-generated SOC reports against source evidence and pinned ATT&amp;CK.</div>
          </div>
          <div className="row">
            <span className={mode === 'live' ? 'provenance-live' : 'provenance-sim'}>
              {mode === 'live' ? `LIVE PROVIDER (${modelName})` : 'SIMULATED MODE — NOT A LIVE MODEL'}
            </span>
          </div>
        </header>
        <div className="content">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/analyses/new" element={<NewAnalysis />} />
            <Route path="/analyses" element={<Analyses />} />
            <Route path="/analyses/:id" element={<AnalysisDetail />} />
            <Route path="/benchmarks" element={<Benchmarks />} />
            <Route path="/benchmarks/runs/:id" element={<BenchmarkDetail />} />
            <Route path="/references" element={<References />} />
            <Route path="/settings" element={<Settings />} />
          </Routes>
        </div>
      </main>
    </div>
  )
}
