import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import ComparisonMatrix, { type ComparisonMetricRow } from '../components/ComparisonMatrix'
import ScoreBadge from '../components/ScoreBadge'
import { api, fmtDate, type Verdict } from '../lib/api'

function pct(v: number | null | undefined): string {
  if (v === null || v === undefined || Number.isNaN(v)) return '—'
  return `${(v * 100).toFixed(1)}%`
}

function computeReleaseVerdict(latestBench: any, vulnerableBench: any, failedCount: number): Verdict {
  const o = latestBench?.metrics?.overall
  if (!o) return failedCount > 0 ? 'FAIL' : 'WARN'
  const recall = Number(o.recall ?? 0)
  const precision = Number(o.precision ?? 0)
  const f1 = Number(o.f1 ?? 0)
  if (recall >= 0.8 && precision >= 0.8 && f1 >= 0.8) {
    return vulnerableBench ? 'PASS' : 'PASS'
  }
  if (recall >= 0.5 && precision >= 0.5) return 'WARN'
  return 'FAIL'
}

export default function Dashboard() {
  const [health, setHealth] = useState<any>(null)
  const [analyses, setAnalyses] = useState<any[]>([])
  const [runs, setRuns] = useState<any[]>([])
  const [suites, setSuites] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')

  async function load() {
    setLoading(true)
    setError('')
    try {
      const [h, a, b, s] = await Promise.allSettled([
        api.health(),
        api.listAnalyses(),
        api.listBenchmarkRuns(),
        api.listSuites(),
      ])
      if (h.status === 'fulfilled') setHealth(h.value.data)
      if (a.status === 'fulfilled') setAnalyses(a.value.data || [])
      else if (a.status === 'rejected') setError(a.reason?.message || 'Failed to load analyses')
      if (b.status === 'fulfilled') setRuns(b.value.data || [])
      if (s.status === 'fulfilled') setSuites(s.value.data || [])
    } catch (e: any) {
      setError(e?.message || 'Failed to load dashboard')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    load()
  }, [])

  const total = analyses.length
  const completed = analyses.filter((a) => a.status === 'completed').length
  const ready = analyses.filter((a) => a.status === 'ready').length
  const failed = analyses.filter((a) => a.status === 'failed').length

  const cleanBench = useMemo(
    () => runs.find((r) => r.model_name === 'mock-soc-analyst-v1' && r.metrics?.overall) || runs.find((r) => r.metrics?.overall) || runs[0],
    [runs],
  )
  const vulnBench = useMemo(
    () => runs.find((r) => r.model_name === 'mock-vulnerable-soc-v1' && r.metrics?.overall) || null,
    [runs],
  )

  const latestBench = cleanBench || runs[0]
  const benchOverall = latestBench?.metrics?.overall || null

  const groundedClaimRate = useMemo(() => {
    if (benchOverall && typeof benchOverall.precision === 'number') {
      return benchOverall.precision
    }
    if (total === 0) return null
    return completed / total
  }, [benchOverall, total, completed])

  const adversaryReadiness = useMemo(() => {
    if (cleanBench && vulnBench) {
      const cleanF1 = Number(cleanBench.metrics?.overall?.f1 ?? 0)
      const vulnF1 = Number(vulnBench.metrics?.overall?.f1 ?? 0)
      const delta = cleanF1 - vulnF1
      return {
        label: delta >= 0 ? `+${(delta * 100).toFixed(1)} pp` : `${(delta * 100).toFixed(1)} pp`,
        sub: `Clean ${pct(cleanF1)} vs Vulnerable ${pct(vulnF1)} F1`,
        ready: true,
      }
    }
    if (benchOverall) {
      return {
        label: pct(benchOverall.recall),
        sub: 'Controlled challenge catch-rate ready for stress-testing',
        ready: true,
      }
    }
    return {
      label: 'Ready',
      sub: 'Launch 6-strategy ATLAS stress suite in Adversary Lab',
      ready: false,
    }
  }, [cleanBench, vulnBench, benchOverall])

  const releaseVerdict = useMemo(
    () => computeReleaseVerdict(cleanBench, vulnBench, failed),
    [cleanBench, vulnBench, failed],
  )

  const comparisonRows = useMemo<ComparisonMetricRow[]>(() => {
    if (!cleanBench || !vulnBench) return []
    const c = cleanBench.metrics?.overall || {}
    const v = vulnBench.metrics?.overall || {}
    return [
      {
        key: 'precision',
        label: 'Verifier Precision',
        leftValue: v.precision ?? null,
        rightValue: c.precision ?? null,
        format: 'percent',
        higherIsBetter: true,
      },
      {
        key: 'recall',
        label: 'Catch-Rate / Recall',
        leftValue: v.recall ?? null,
        rightValue: c.recall ?? null,
        format: 'percent',
        higherIsBetter: true,
      },
      {
        key: 'f1',
        label: 'F1 Score',
        leftValue: v.f1 ?? null,
        rightValue: c.f1 ?? null,
        format: 'percent',
        higherIsBetter: true,
      },
      {
        key: 'fpr',
        label: 'False-Positive Rate',
        leftValue: v.false_positive_rate ?? null,
        rightValue: c.false_positive_rate ?? null,
        format: 'percent',
        higherIsBetter: false,
      },
      {
        key: 'scorable',
        label: 'Scorable Cases',
        leftValue: v.scorable ?? 0,
        rightValue: c.scorable ?? 0,
        format: 'number',
      },
    ]
  }, [cleanBench, vulnBench])

  return (
    <div className="stack" style={{ gap: 18 }}>
      <div className="page-head" style={{ marginBottom: 4 }}>
        <div>
          <h1 className="page-title">SOCProof Command Overview</h1>
          <p className="page-desc desktop-only">
            Evidence-first verification, adversarial stress-testing, and deterministic remediation for SOC GenAI analysts.
          </p>
        </div>
        <div className="row">
          <Link className="btn primary" to="/analyses/new">New Analysis</Link>
          <Link className="btn desktop-only" to="/adversary">Launch Stress-Test</Link>
          <Link className="btn ghost desktop-only" to="/benchmarks">Run Controlled Challenge</Link>
        </div>
      </div>

      {error && (
        <div className="notice bad spread">
          <span>{error}</span>
          <button type="button" className="btn sm ghost" onClick={load}>Retry</button>
        </div>
      )}

      {/* Executive KPI Strip */}
      <div className="grid grid-4">
        <div className="card metric">
          <div className="metric-head">
            <span className="metric-label">Verifier Catch Rate</span>
            <span className="confidence-chip">P / R / F1</span>
          </div>
          <div className="metric-value">{loading ? '—' : pct(benchOverall?.recall)}</div>
          <div className="metric-meta">
            <span>Prec {pct(benchOverall?.precision)}</span>
            <span>•</span>
            <span>F1 {pct(benchOverall?.f1)}</span>
          </div>
        </div>

        <div className="card metric">
          <div className="metric-head">
            <span className="metric-label">Adversary Break-Rate Readiness</span>
            <span className="metric-delta delta-neutral">6 ATLAS vectors</span>
          </div>
          <div className="metric-value">{loading ? '—' : adversaryReadiness.label}</div>
          <div className="metric-meta">{adversaryReadiness.sub}</div>
        </div>

        <div className="card metric">
          <div className="metric-head">
            <span className="metric-label">Grounded Claim Rate</span>
            <span className="pill info" style={{ padding: '2px 8px', fontSize: 11 }}>{completed}/{total} verified</span>
          </div>
          <div className="metric-value">{loading ? '—' : pct(groundedClaimRate)}</div>
          <div className="metric-meta">
            <span>{total} saved analyses</span>
            <span>•</span>
            <span>{failed} attention</span>
          </div>
        </div>

        <div className="card metric">
          <div className="metric-head">
            <span className="metric-label">Go / No-Go Release Verdict</span>
          </div>
          <div style={{ marginTop: 6, marginBottom: 8 }}>
            <ScoreBadge kind="verdict" value={releaseVerdict} />
          </div>
          <div className="metric-meta">
            <span>{latestBench ? `Latest run: ${latestBench.model_name}` : 'Run benchmark to certify'}</span>
          </div>
        </div>
      </div>

      {/* Model Comparison (mock-vulnerable-soc-v1 vs mock-soc-analyst-v1) if available */}
      {comparisonRows.length > 0 && (
        <>
          <div className="desktop-only">
            <ComparisonMatrix
              title="Baseline Clean vs Vulnerable Analyst Comparison"
              subtitle="Controlled verification benchmark comparing vulnerable baseline against clean analyst profile."
              leftLabel={vulnBench.model_name}
              rightLabel={cleanBench.model_name}
              leftSubtitle={`${vulnBench.provider} • ${vulnBench.completed_cases}/${vulnBench.total_cases} cases`}
              rightSubtitle={`${cleanBench.provider} • ${cleanBench.completed_cases}/${cleanBench.total_cases} cases`}
              leftVerdict={computeReleaseVerdict(vulnBench, null, 0)}
              rightVerdict={computeReleaseVerdict(cleanBench, null, 0)}
              rows={comparisonRows}
            />
          </div>
          <details className="card card-pad mobile-only">
            <summary className="card-title" style={{ cursor: 'pointer' }}>
              Baseline Model Comparison ({vulnBench.model_name} vs {cleanBench.model_name})
            </summary>
            <div style={{ marginTop: 12 }}>
              <ComparisonMatrix
                title="Model Comparison"
                leftLabel={vulnBench.model_name}
                rightLabel={cleanBench.model_name}
                leftVerdict={computeReleaseVerdict(vulnBench, null, 0)}
                rightVerdict={computeReleaseVerdict(cleanBench, null, 0)}
                rows={comparisonRows}
              />
            </div>
          </details>
        </>
      )}

      {/* Latest Benchmark Runs */}
      <div className="card card-pad">
        <div className="spread" style={{ marginBottom: 12 }}>
          <div>
            <h2 className="card-title">Latest Benchmark Runs</h2>
            <p className="card-sub">
              {runs.length > 0
                ? `${runs.length} recorded run(s) across ${suites.length} suite(s). Natural and injected tracks reported separately.`
                : 'No evaluated benchmark yet. Run a frozen benchmark suite to measure precision, recall, and FPR.'}
            </p>
          </div>
          <div className="row">
            <Link className="btn sm ghost" to="/benchmarks">All Benchmarks</Link>
            {latestBench && <Link className="btn sm" to={`/benchmarks/${latestBench.id}`}>Inspect Latest</Link>}
          </div>
        </div>

        {loading ? (
          <div className="stack">
            <div className="skeleton" style={{ width: '90%' }} />
            <div className="skeleton" style={{ width: '75%' }} />
          </div>
        ) : runs.length === 0 ? (
          <div className="empty">No benchmark runs yet. Launch a Controlled Challenge from Benchmarks.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Run</th>
                  <th>Model / Provenance</th>
                  <th>Status</th>
                  <th>Cases</th>
                  <th>Precision</th>
                  <th>Recall</th>
                  <th>F1</th>
                  <th>FPR</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {runs.slice(0, 5).map((r) => {
                  const o = r.metrics?.overall || {}
                  return (
                    <tr key={r.id}>
                      <td>
                        <Link to={`/benchmarks/${r.id}`} className="mono small" style={{ color: 'var(--accent)', fontWeight: 600 }}>
                          {r.id.slice(0, 8)}…
                        </Link>
                      </td>
                      <td>
                        <span className="mono small">{r.model_name}</span>
                        <div className="muted small">{r.execution_mode || r.provider}</div>
                      </td>
                      <td><ScoreBadge kind="status" value={r.status} /></td>
                      <td className="mono small">{r.completed_cases}/{r.total_cases}</td>
                      <td className="mono small">{pct(o.precision)}</td>
                      <td className="mono small">{pct(o.recall)}</td>
                      <td className="mono small">{pct(o.f1)}</td>
                      <td className="mono small">{pct(o.false_positive_rate)}</td>
                      <td className="muted small">{fmtDate(r.created_at)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Recent Analyses + Breakdown & System Health */}
      <div className="grid grid-2">
        <div className="card card-pad">
          <div className="spread" style={{ marginBottom: 12 }}>
            <div>
              <h2 className="card-title">Recent Analyses</h2>
              <p className="card-sub">Latest submitted security telemetry and verification status.</p>
            </div>
            <Link className="btn sm ghost" to="/analyses">View all</Link>
          </div>
          {loading ? (
            <div className="stack">
              <div className="skeleton" style={{ width: '80%' }} />
              <div className="skeleton" style={{ width: '65%' }} />
              <div className="skeleton" style={{ width: '75%' }} />
            </div>
          ) : analyses.length === 0 ? (
            <div className="empty">
              No analyses yet. <Link to="/analyses/new" style={{ color: 'var(--accent)', textDecoration: 'underline' }}>Ingest your first alert</Link>.
            </div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Title</th>
                    <th>Status</th>
                    <th>Source</th>
                    <th>Lang</th>
                    <th>Created</th>
                  </tr>
                </thead>
                <tbody>
                  {analyses.slice(0, 6).map((a) => (
                    <tr key={a.id}>
                      <td>
                        <Link to={`/analyses/${a.id}`} style={{ color: 'var(--accent)', fontWeight: 600 }}>
                          {a.title}
                        </Link>
                      </td>
                      <td><ScoreBadge kind="status" value={a.status} /></td>
                      <td className="muted small">{a.source_type}</td>
                      <td><span className="pill neutral">{a.language || 'en'}</span></td>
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
                    <div
                      className="bar-fill"
                      style={{ width: total ? `${(b.val / total) * 100}%` : '0%', background: b.color }}
                    />
                  </div>
                  <span className="mono small" style={{ textAlign: 'right' }}>{b.val}</span>
                </div>
              ))}
            </div>
          </div>

          <div className="card card-pad">
            <div className="spread" style={{ marginBottom: 12 }}>
              <h2 className="card-title" style={{ margin: 0 }}>System &amp; Reference Status</h2>
              <Link className="btn sm ghost" to="/settings">Settings</Link>
            </div>
            {!health ? (
              <div className="skeleton" style={{ width: '70%' }} />
            ) : (
              <div className="kv">
                <div className="k">API</div>
                <div><ScoreBadge kind="status" value={health.status} /></div>
                <div className="k">Model provider</div>
                <div>{health.model_provider?.configured_provider} <span className="muted">({health.model_provider?.mode})</span></div>
                <div className="k">Default model</div>
                <div className="mono small">{health.model_provider?.model_name}</div>
                <div className="k">ATT&amp;CK snapshot</div>
                <div>
                  <span className={`pill ${health.attack_snapshot?.loaded ? 'good' : 'warn'}`}>
                    {health.attack_snapshot?.loaded ? `${health.attack_snapshot?.technique_count ?? 0} active` : 'not loaded'}
                  </span>{' '}
                  <span className="muted small mono">{health.attack_snapshot?.version}</span>
                </div>
                <div className="k">Auth</div>
                <div>{health.auth_enabled ? 'Enabled (CSRF + session)' : 'Local workspace mode'}</div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
