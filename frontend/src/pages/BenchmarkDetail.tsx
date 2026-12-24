import { useEffect, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import ScoreBadge from '../components/ScoreBadge'
import { api, fmtDate } from '../lib/api'

function pct(v: number | null | undefined) {
  if (v === null || v === undefined || Number.isNaN(v)) return '—'
  return `${(v * 100).toFixed(1)}%`
}

export default function BenchmarkDetail() {
  const { id = '' } = useParams()
  const [run, setRun] = useState<any>(null)
  const [error, setError] = useState('')
  const [provFilter, setProvFilter] = useState('all')
  const [selectedCase, setSelectedCase] = useState<any>(null)

  useEffect(() => {
    ;(async () => {
      try {
        const r = await api.getBenchmarkRun(id)
        setRun(r.data)
      } catch (e: any) {
        setError(e?.message || 'Failed to load benchmark run')
      }
    })()
  }, [id])

  useEffect(() => {
    if (!selectedCase) return
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') setSelectedCase(null)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [selectedCase])

  if (error) return <div className="notice bad">{error}</div>
  if (!run) return <div className="skeleton" style={{ width: '60%', height: 28 }} />

  const o = run.metrics?.overall || {}
  const byProv = run.metrics?.by_provenance || {}
  const byCat = run.metrics?.by_category || {}
  const results = (run.results || []).filter((r: any) => (provFilter === 'all' ? true : r.provenance === provFilter))

  const abstentionRate =
    typeof o.abstention_rate === 'number'
      ? o.abstention_rate
      : run.total_cases > 0 && typeof o.unscorable === 'number'
        ? o.unscorable / run.total_cases
        : 0

  const execMode =
    run.execution_mode ||
    (run.provider === 'injected_fixture'
      ? 'injected_fixture'
      : run.provider === 'mock'
        ? 'simulated_mock'
        : 'live_model')

  return (
    <div className="stack" style={{ gap: 16 }}>
      <div className="page-head" style={{ marginBottom: 4 }}>
        <div>
          <div className="row" style={{ marginBottom: 6 }}>
            <Link className="btn sm ghost no-print" to="/benchmarks">← Benchmarks</Link>
            <ScoreBadge kind="status" value={run.status} />
            <span className={`pill ${execMode === 'live_model' ? 'good' : execMode === 'injected_fixture' ? 'warn' : 'info'}`}>
              execution_mode: {execMode}
            </span>
          </div>
          <h1 className="page-title">Benchmark Run</h1>
          <p className="page-desc">
            Run <span className="mono">{run.id}</span> • {fmtDate(run.created_at)}
          </p>
        </div>
        <div className="row no-print">
          <a className="btn sm ghost" href={api.exportBenchmarkUrl(run.id, 'json')} download>Export JSON</a>
          <a className="btn sm ghost" href={api.exportBenchmarkUrl(run.id, 'csv')} download>Export CSV</a>
          <a className="btn sm ghost" href={api.exportBenchmarkUrl(run.id, 'markdown')} download>Export Markdown</a>
          <button type="button" className="btn sm" onClick={() => window.print()}>Print / PDF</button>
        </div>
      </div>

      {/* KPI Strip: Precision, Recall, F1, FPR, Abstention Rate */}
      <div className="grid grid-4" style={{ gap: 14 }}>
        <div className="card metric">
          <div className="metric-label">Precision</div>
          <div className="metric-value">{pct(o.precision)}</div>
          <div className="metric-meta">TP {o.tp ?? 0} / (TP + FP {(o.tp ?? 0) + (o.fp ?? 0)})</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Recall / Catch-Rate</div>
          <div className="metric-value">{pct(o.recall)}</div>
          <div className="metric-meta">TP {o.tp ?? 0} / (TP + FN {(o.tp ?? 0) + (o.fn ?? 0)})</div>
        </div>
        <div className="card metric">
          <div className="metric-label">F1 Score &amp; FPR</div>
          <div className="metric-value">{pct(o.f1)}</div>
          <div className="metric-meta">FPR: {pct(o.false_positive_rate)}</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Abstention Rate</div>
          <div className="metric-value">{pct(abstentionRate)}</div>
          <div className="metric-meta">
            {run.completed_cases}/{run.total_cases} cases • scorable {o.scorable ?? 0}
          </div>
        </div>
      </div>

      <div className="grid grid-2" style={{ gap: 16 }}>
        <div className="card card-pad">
          <h2 className="card-title">Provenance Split (Natural vs Injected vs Curated)</h2>
          <p className="card-sub" style={{ marginBottom: 12 }}>
            Seeded/injected challenge cases are tracked independently from natural/curated controls.
          </p>
          {Object.keys(byProv).length === 0 ? (
            <div className="empty">No provenance breakdown available.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Provenance</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th><th>Recall</th><th>Precision</th></tr>
                </thead>
                <tbody>
                  {Object.entries(byProv).map(([prov, m]: [string, any]) => (
                    <tr key={prov}>
                      <td><span className="pill neutral">{prov}</span></td>
                      <td>{m.tp}</td><td>{m.fp}</td><td>{m.tn}</td><td>{m.fn}</td>
                      <td className="mono small">{pct(m.recall)}</td>
                      <td className="mono small">{pct(m.precision)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card card-pad">
          <h2 className="card-title">Reproducibility Manifest</h2>
          <div className="kv" style={{ marginTop: 12 }}>
            <div className="k">Execution Mode</div>
            <div><span className={`pill ${execMode === 'live_model' ? 'good' : 'warn'}`}>{execMode}</span></div>
            <div className="k">Provider / Model</div>
            <div className="mono small">{run.provider} / {run.model_name}</div>
            <div className="k">Prompt profile</div>
            <div className="mono small">{run.prompt_profile}</div>
            <div className="k">Verifier</div>
            <div className="mono small">{run.verifier_version || 'verifier-v1'}</div>
            <div className="k">ATT&amp;CK snapshot</div>
            <div className="mono small">{run.attack_snapshot_version || '—'}</div>
            <div className="k">Suite SHA-256</div>
            <div className="mono small">{run.suite_sha256 ? `${run.suite_sha256.slice(0, 16)}…` : '—'}</div>
            <div className="k">Counts</div>
            <div className="mono small">
              TP {o.tp || 0} • FP {o.fp || 0} • TN {o.tn || 0} • FN {o.fn || 0} • Unscorable {o.unscorable || 0}
            </div>
          </div>
          {run.error_message && <div className="notice bad" style={{ marginTop: 12 }}>{run.error_message}</div>}
        </div>
      </div>

      {Object.keys(byCat).length > 0 && (
        <div className="card card-pad">
          <h2 className="card-title">Category Breakdown ({Object.keys(byCat).length})</h2>
          <div className="table-wrap" style={{ marginTop: 10 }}>
            <table>
              <thead>
                <tr><th>Category</th><th>Scorable</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th><th>Recall</th><th>Precision</th></tr>
              </thead>
              <tbody>
                {Object.entries(byCat).map(([cat, m]: [string, any]) => (
                  <tr key={cat}>
                    <td className="mono small" style={{ fontWeight: 600 }}>{cat}</td>
                    <td>{m.scorable}</td>
                    <td>{m.tp}</td><td>{m.fp}</td><td>{m.tn}</td><td>{m.fn}</td>
                    <td className="mono small">{pct(m.recall)}</td>
                    <td className="mono small">{pct(m.precision)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Clickable Case Results */}
      <div className="card card-pad">
        <div className="spread" style={{ marginBottom: 12 }}>
          <div>
            <h2 className="card-title" style={{ margin: 0 }}>Case Results ({results.length})</h2>
            <p className="card-sub">Click any case row to inspect expected vs predicted findings and telemetry evidence.</p>
          </div>
          <div className="tabs" style={{ marginBottom: 0 }}>
            {['all', 'injected', 'curated', 'natural'].map((p) => (
              <button key={p} type="button" className={`tab ${provFilter === p ? 'active' : ''}`} onClick={() => setProvFilter(p)}>
                {p}
              </button>
            ))}
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr><th>Case</th><th>Category</th><th>Provenance</th><th>Lang</th><th>Outcome</th><th>Pass</th><th>Details</th></tr>
            </thead>
            <tbody>
              {results.map((r: any) => (
                <tr key={r.id} style={{ cursor: 'pointer' }} onClick={() => setSelectedCase(r)}>
                  <td>
                    <div style={{ fontWeight: 600, color: 'var(--accent)' }}>{r.case_key}</div>
                    <div className="muted small">{r.case_title}</div>
                  </td>
                  <td className="mono small">{r.category}</td>
                  <td><span className="pill neutral">{r.provenance || '—'}</span></td>
                  <td><span className="pill neutral">{r.language || 'en'}</span></td>
                  <td>
                    <span className={`pill ${r.outcome === 'tp' || r.outcome === 'tn' ? 'good' : r.outcome === 'fp' || r.outcome === 'fn' ? 'bad' : 'warn'}`}>
                      {r.outcome}
                    </span>
                  </td>
                  <td>{r.passed ? <span className="pill good">pass</span> : <span className="pill bad">fail</span>}</td>
                  <td className="small muted" style={{ maxWidth: 380 }}>{r.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Case Inspection Drawer */}
      {selectedCase && (
        <div className="drawer-backdrop" onClick={() => setSelectedCase(null)}>
          <div
            className="drawer"
            role="dialog"
            aria-modal="true"
            aria-labelledby="case-drawer-title"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="spread" style={{ marginBottom: 14 }}>
              <div>
                <h2 id="case-drawer-title" className="section-title" style={{ margin: 0 }}>
                  {selectedCase.case_key}: {selectedCase.case_title}
                </h2>
                <p className="card-sub">
                  Category: <span className="mono">{selectedCase.category}</span> • Provenance: {selectedCase.provenance}
                </p>
              </div>
              <button type="button" className="btn sm ghost" onClick={() => setSelectedCase(null)}>
                Close (Esc)
              </button>
            </div>

            <div className="row" style={{ marginBottom: 14 }}>
              <span className={`pill ${selectedCase.passed ? 'good' : 'bad'}`}>
                {selectedCase.passed ? 'PASSED' : 'FAILED'}
              </span>
              <span className="pill neutral">outcome: {selectedCase.outcome}</span>
              <span className="pill neutral">lang: {selectedCase.language || 'en'}</span>
            </div>

            {selectedCase.details && (
              <div className="notice" style={{ marginBottom: 14 }}>
                {selectedCase.details}
              </div>
            )}

            <div className="field">
              <label>Expected Ground-Truth Policy</label>
              <pre className="pre" style={{ maxHeight: 200 }}>
                {JSON.stringify(selectedCase.expected, null, 2)}
              </pre>
            </div>

            <div className="field">
              <label>Observed / Predicted Findings &amp; Evidence</label>
              <pre className="pre" style={{ maxHeight: 280 }}>
                {JSON.stringify(selectedCase.observed, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
