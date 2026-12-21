import { useEffect, useState } from 'react'
import { useParams, Link } from 'react-router-dom'
import { api, fmtDate, statusTone } from '../lib/api'

function pct(v: number | null | undefined) {
  if (v === null || v === undefined || Number.isNaN(v)) return '—'
  return `${(v * 100).toFixed(1)}%`
}

export default function BenchmarkDetail() {
  const { id = '' } = useParams()
  const [run, setRun] = useState<any>(null)
  const [error, setError] = useState('')
  const [provFilter, setProvFilter] = useState('all')

  useEffect(() => {
    (async () => {
      try {
        const r = await api.getBenchmarkRun(id)
        setRun(r.data)
      } catch (e: any) {
        setError(e.message)
      }
    })()
  }, [id])

  if (error) return <div className="notice bad">{error}</div>
  if (!run) return <div className="skeleton" style={{ width: '60%', height: 28 }} />

  const o = run.metrics?.overall || {}
  const byProv = run.metrics?.by_provenance || {}
  const byCat = run.metrics?.by_category || {}
  const results = (run.results || []).filter((r: any) => provFilter === 'all' ? true : r.provenance === provFilter)

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Benchmark Run</h1>
          <p className="page-desc">Run <span className="mono">{run.id}</span> • {fmtDate(run.created_at)}</p>
        </div>
        <div className="row">
          <a className="btn ghost" href={api.exportBenchmarkUrl(run.id, 'json')} download>Export JSON</a>
          <a className="btn ghost" href={api.exportBenchmarkUrl(run.id, 'csv')} download>Export CSV</a>
          <a className="btn ghost" href={api.exportBenchmarkUrl(run.id, 'markdown')} download>Export Markdown</a>
          <Link className="btn" to="/benchmarks">Back to Benchmarks</Link>
        </div>
      </div>

      <div className="grid grid-4" style={{ marginBottom: 16 }}>
        <div className="card metric"><div className="metric-label">Status</div><div style={{ marginTop: 8 }}><span className={`pill ${statusTone(run.status)}`}>{run.status}</span></div><div className="metric-meta">{run.completed_cases}/{run.total_cases} cases (scorable {o.scorable || 0})</div></div>
        <div className="card metric"><div className="metric-label">Precision</div><div className="metric-value">{pct(o.precision)}</div><div className="metric-meta">TP / (TP + FP)</div></div>
        <div className="card metric"><div className="metric-label">Recall / Catch-Rate</div><div className="metric-value">{pct(o.recall)}</div><div className="metric-meta">TP / (TP + FN)</div></div>
        <div className="card metric"><div className="metric-label">F1</div><div className="metric-value">{pct(o.f1)}</div><div className="metric-meta">FPR {pct(o.false_positive_rate)}</div></div>
      </div>

      <div className="grid grid-2" style={{ marginBottom: 16 }}>
        <div className="card card-pad">
          <h2 className="card-title">Provenance Split (Natural vs Injected vs Curated)</h2>
          <p className="card-sub" style={{ marginBottom: 12 }}>Seeded/injected challenge cases are separated from natural/curated controls.</p>
          {Object.keys(byProv).length === 0 ? (
            <div className="empty">No provenance breakdown available.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead><tr><th>Provenance</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th><th>Recall</th><th>Precision</th></tr></thead>
                <tbody>
                  {Object.entries(byProv).map(([prov, m]: [string, any]) => (
                    <tr key={prov}>
                      <td><span className="pill neutral">{prov}</span></td>
                      <td>{m.tp}</td><td>{m.fp}</td><td>{m.tn}</td><td>{m.fn}</td>
                      <td>{pct(m.recall)}</td><td>{pct(m.precision)}</td>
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
            <div className="k">Provider / Model</div><div className="mono small">{run.provider} / {run.model_name}</div>
            <div className="k">Prompt profile</div><div className="mono small">{run.prompt_profile}</div>
            <div className="k">Verifier</div><div className="mono small">{run.verifier_version || 'verifier-v1'}</div>
            <div className="k">ATT&amp;CK snapshot</div><div className="mono small">{run.attack_snapshot_version || '—'}</div>
            <div className="k">Suite SHA-256</div><div className="mono small">{run.suite_sha256 ? `${run.suite_sha256.slice(0, 16)}…` : '—'}</div>
            <div className="k">Counts</div><div className="mono small">TP {o.tp || 0} • FP {o.fp || 0} • TN {o.tn || 0} • FN {o.fn || 0} • Unscorable {o.unscorable || 0}</div>
          </div>
          {run.error_message && <div className="notice bad" style={{ marginTop: 12 }}>{run.error_message}</div>}
        </div>
      </div>

      {Object.keys(byCat).length > 0 && (
        <div className="card card-pad" style={{ marginBottom: 16 }}>
          <h2 className="card-title">Category Breakdown</h2>
          <div className="table-wrap" style={{ marginTop: 10 }}>
            <table>
              <thead><tr><th>Category</th><th>Scorable</th><th>TP</th><th>FP</th><th>TN</th><th>FN</th><th>Recall</th><th>Precision</th></tr></thead>
              <tbody>
                {Object.entries(byCat).map(([cat, m]: [string, any]) => (
                  <tr key={cat}>
                    <td className="mono small">{cat}</td>
                    <td>{m.scorable}</td>
                    <td>{m.tp}</td><td>{m.fp}</td><td>{m.tn}</td><td>{m.fn}</td>
                    <td>{pct(m.recall)}</td><td>{pct(m.precision)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="card card-pad">
        <div className="spread" style={{ marginBottom: 12 }}>
          <div>
            <h2 className="card-title" style={{ margin: 0 }}>Case Results</h2>
            <p className="card-sub">Per-case observed vs expected outcomes.</p>
          </div>
          <div className="tabs" style={{ marginBottom: 0 }}>
            {['all', 'injected', 'curated', 'natural'].map((p) => (
              <button key={p} className={`tab ${provFilter === p ? 'active' : ''}`} onClick={() => setProvFilter(p)}>{p}</button>
            ))}
          </div>
        </div>
        <div className="table-wrap">
          <table>
            <thead><tr><th>Case</th><th>Category</th><th>Provenance</th><th>Outcome</th><th>Pass</th><th>Details</th></tr></thead>
            <tbody>
              {results.map((r: any) => (
                <tr key={r.id}>
                  <td><div style={{ fontWeight: 600 }}>{r.case_key}</div><div className="muted small">{r.case_title}</div></td>
                  <td className="muted small">{r.category}</td>
                  <td><span className="pill neutral">{r.provenance || '—'}</span></td>
                  <td><span className={`pill ${r.outcome === 'tp' || r.outcome === 'tn' ? 'good' : r.outcome === 'fp' || r.outcome === 'fn' ? 'bad' : 'warn'}`}>{r.outcome}</span></td>
                  <td>{r.passed ? <span className="pill good">pass</span> : <span className="pill bad">fail</span>}</td>
                  <td className="small muted" style={{ maxWidth: 420 }}>{r.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  )
}
