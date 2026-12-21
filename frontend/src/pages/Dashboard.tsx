import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, fmtDate, statusTone } from '../lib/api'

function pct(v: number | null | undefined) {
  if (v === null || v === undefined || Number.isNaN(v)) return '—'
  return `${(v * 100).toFixed(1)}%`
}

export default function Dashboard() {
  const [health, setHealth] = useState<any>(null)
  const [analyses, setAnalyses] = useState<any[]>([])
  const [runs, setRuns] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  async function load() {
    setLoading(true)
    setError('')
    try {
      const [h, a, b] = await Promise.all([api.health(), api.listAnalyses(), api.listBenchmarkRuns()])
      setHealth(h.data)
      setAnalyses(a.data || [])
      setRuns(b.data || [])
    } catch (e: any) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  const total = analyses.length
  const completed = analyses.filter((a) => a.status === 'completed').length
  const ready = analyses.filter((a) => a.status === 'ready').length
  const failed = analyses.filter((a) => a.status === 'failed').length
  const latestBench = runs[0]
  const benchOverall = latestBench?.metrics?.overall || null

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Overview</h1>
          <p className="page-desc">
            Monitor verification activity, recent analyses, and benchmark health. SOCProof evaluates AI-generated SOC reports against source evidence.
          </p>
        </div>
        <div className="row">
          <Link className="btn primary" to="/analyses/new">New Analysis</Link>
          <Link className="btn" to="/benchmarks">Run Benchmark</Link>
        </div>
      </div>

      {error && (
        <div className="notice bad spread" style={{ marginBottom: 16 }}>
          <span>{error}</span>
          <button className="btn ghost" onClick={load}>Retry</button>
        </div>
      )}

      <div className="grid grid-4" style={{ marginBottom: 16 }}>
        <div className="card metric">
          <div className="metric-label">Analyses</div>
          <div className="metric-value">{loading ? '—' : total}</div>
          <div className="metric-meta">Total saved analyses</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Completed</div>
          <div className="metric-value">{loading ? '—' : completed}</div>
          <div className="metric-meta">Verified analyses</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Failed / Attention</div>
          <div className="metric-value">{loading ? '—' : failed}</div>
          <div className="metric-meta">Schema-invalid or provider errors</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Benchmark Runs</div>
          <div className="metric-value">{loading ? '—' : runs.length}</div>
          <div className="metric-meta">{latestBench ? `Latest: ${latestBench.status}` : 'No evaluated benchmark yet'}</div>
        </div>
      </div>

      <div className="card card-pad" style={{ marginBottom: 16 }}>
        <div className="spread" style={{ marginBottom: 10 }}>
          <div>
            <h2 className="card-title">Latest Benchmark Metrics</h2>
            <p className="card-sub">
              {latestBench
                ? `Run ${latestBench.id.slice(0, 8)} • ${latestBench.provider} / ${latestBench.model_name} • ${latestBench.completed_cases}/${latestBench.total_cases} cases`
                : 'No evaluated benchmark yet. Run a frozen benchmark suite to measure verifier precision, recall, and false-positive rate.'}
            </p>
          </div>
          {latestBench && <Link className="btn ghost" to={`/benchmarks/runs/${latestBench.id}`}>Inspect Run</Link>}
        </div>
        {!benchOverall ? (
          <div className="empty">No evaluated benchmark yet.</div>
        ) : (
          <div className="grid grid-4" style={{ marginTop: 10 }}>
            <div className="finding">
              <div className="muted small">Catch-Rate / Recall</div>
              <div className="metric-value" style={{ marginTop: 6 }}>{pct(benchOverall.recall)}</div>
              <div className="muted small" style={{ marginTop: 4 }}>TP {benchOverall.tp} / {benchOverall.tp + benchOverall.fn}</div>
            </div>
            <div className="finding">
              <div className="muted small">Precision</div>
              <div className="metric-value" style={{ marginTop: 6 }}>{pct(benchOverall.precision)}</div>
              <div className="muted small" style={{ marginTop: 4 }}>TP {benchOverall.tp} / {benchOverall.tp + benchOverall.fp}</div>
            </div>
            <div className="finding">
              <div className="muted small">False-Positive Rate</div>
              <div className="metric-value" style={{ marginTop: 6 }}>{pct(benchOverall.false_positive_rate)}</div>
              <div className="muted small" style={{ marginTop: 4 }}>FP {benchOverall.fp} / {benchOverall.fp + benchOverall.tn}</div>
            </div>
            <div className="finding">
              <div className="muted small">F1 Score</div>
              <div className="metric-value" style={{ marginTop: 6 }}>{pct(benchOverall.f1)}</div>
              <div className="muted small" style={{ marginTop: 4 }}>Scorable: {benchOverall.scorable}</div>
            </div>
          </div>
        )}
      </div>

      <div className="grid grid-2">
        <div className="card card-pad">
          <div className="spread" style={{ marginBottom: 12 }}>
            <div>
              <h2 className="card-title">Recent Analyses</h2>
              <p className="card-sub">Latest submitted events and verification status.</p>
            </div>
            <Link className="btn ghost" to="/analyses">View all</Link>
          </div>
          {loading ? (
            <div className="stack">
              <div className="skeleton" style={{ width: '80%' }} />
              <div className="skeleton" style={{ width: '65%' }} />
              <div className="skeleton" style={{ width: '75%' }} />
            </div>
          ) : analyses.length === 0 ? (
            <div className="empty">No analyses yet. Create one to start verifying.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Title</th><th>Status</th><th>Source</th><th>Created</th></tr></thead>
                <tbody>
                  {analyses.slice(0, 6).map((a) => (
                    <tr key={a.id}>
                      <td><Link to={`/analyses/${a.id}`} style={{ color: '#8dc0ff' }}>{a.title}</Link></td>
                      <td><span className={`pill ${statusTone(a.status)}`}>{a.status}</span></td>
                      <td className="muted">{a.source_type}</td>
                      <td className="muted small">{fmtDate(a.created_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="stack">
          <div className="card card-pad">
            <h2 className="card-title">Analysis Status Breakdown</h2>
            <p className="card-sub" style={{ marginBottom: 12 }}>Distribution across saved analyses (total: {total}).</p>
            <div className="stack">
              {[
                { label: 'Completed', val: completed, color: 'var(--good)' },
                { label: 'Ready', val: ready, color: 'var(--accent)' },
                { label: 'Failed', val: failed, color: 'var(--bad)' },
              ].map((b) => (
                <div key={b.label} className="bar-row">
                  <span className="muted">{b.label}</span>
                  <div className="bar-track" role="img" aria-label={`${b.label}: ${b.val} of ${total}`}>
                    <div className="bar-fill" style={{ width: total ? `${(b.val / total) * 100}%` : '0%', background: b.color }} />
                  </div>
                  <span className="mono small" style={{ textAlign: 'right' }}>{b.val}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="card card-pad">
            <h2 className="card-title">System Status</h2>
            <p className="card-sub" style={{ marginBottom: 14 }}>Runtime configuration and verification dependencies.</p>
            {!health ? (
              <div className="skeleton" style={{ width: '70%' }} />
            ) : (
              <div className="kv">
                <div className="k">API</div><div><span className={`pill ${statusTone(health.status)}`}>{health.status}</span></div>
                <div className="k">Model provider</div><div>{health.model_provider?.configured_provider} <span className="muted">({health.model_provider?.mode})</span></div>
                <div className="k">Model name</div><div className="mono">{health.model_provider?.model_name}</div>
                <div className="k">ATT&amp;CK snapshot</div><div>{health.attack_snapshot?.loaded ? <span className="pill good">loaded</span> : <span className="pill warn">not loaded</span>} <span className="muted small">{health.attack_snapshot?.version}</span></div>
                <div className="k">Auth</div><div>{health.auth_enabled ? 'enabled' : 'disabled (local mode)'}</div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
