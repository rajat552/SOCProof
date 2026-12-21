import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, fmtDate, statusTone } from '../lib/api'

function pct(v: number | null | undefined) {
  if (v === null || v === undefined || Number.isNaN(v)) return '—'
  return `${(v * 100).toFixed(1)}%`
}

export default function Benchmarks() {
  const [suites, setSuites] = useState<any[]>([])
  const [runs, setRuns] = useState<any[]>([])
  const [selectedSuite, setSelectedSuite] = useState('')
  const [promptProfile, setPromptProfile] = useState('default')
  const [newSuiteName, setNewSuiteName] = useState('')
  const [newSuiteDesc, setNewSuiteDesc] = useState('')
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')

  async function load() {
    setLoading(true)
    setError('')
    try {
      const [s, r] = await Promise.all([api.listSuites(), api.listBenchmarkRuns()])
      setSuites(s.data || [])
      setRuns(r.data || [])
      if (!selectedSuite && (s.data || []).length > 0) {
        const frozenFirst = (s.data || []).find((x: any) => x.frozen) || s.data[0]
        setSelectedSuite(frozenFirst.id)
      }
    } catch (e: any) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  async function run() {
    if (!selectedSuite) return
    setRunning(true)
    setError('')
    try {
      await api.runBenchmark({ suite_id: selectedSuite, prompt_profile: promptProfile })
      await load()
    } catch (e: any) {
      setError(e.message)
    } finally {
      setRunning(false)
    }
  }

  async function createSuite(e: React.FormEvent) {
    e.preventDefault()
    if (!newSuiteName.trim()) return
    setError('')
    try {
      await api.createSuite({ name: newSuiteName, description: newSuiteDesc, provenance_class: 'curated' })
      setNewSuiteName('')
      setNewSuiteDesc('')
      await load()
    } catch (e: any) {
      setError(e.message)
    }
  }

  async function freeze(suiteId: string) {
    setError('')
    try {
      await api.freezeSuite(suiteId)
      await load()
    } catch (e: any) {
      setError(e.message)
    }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Benchmarks</h1>
          <p className="page-desc">
            Run frozen evaluation suites and measure verifier outcomes. Natural and injected test tracks are scored and reported separately.
          </p>
        </div>
      </div>

      {error && <div className="notice bad" style={{ marginBottom: 16 }}>{error}</div>}

      <div className="grid grid-2" style={{ marginBottom: 16 }}>
        <div className="card card-pad">
          <h2 className="card-title">Run a Frozen Benchmark</h2>
          <p className="card-sub" style={{ marginBottom: 14 }}>
            Select a frozen suite and prompt profile. Controlled-challenge suites test seeded errors deterministically.
          </p>
          <div className="field">
            <label htmlFor="bench-suite">Suite</label>
            <select id="bench-suite" className="input" value={selectedSuite} onChange={(e) => setSelectedSuite(e.target.value)}>
              {suites.map((s) => (
                <option key={s.id} value={s.id} disabled={!s.frozen}>
                  {s.name} ({s.case_count} cases • {s.provenance_class}{s.frozen ? '' : ' • draft'})
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="bench-prompt">Prompt Profile</label>
            <select id="bench-prompt" className="input" value={promptProfile} onChange={(e) => setPromptProfile(e.target.value)}>
              <option value="default">default</option>
              <option value="strict">strict</option>
              <option value="hindi_bilingual">hindi_bilingual</option>
            </select>
          </div>
          <div className="row">
            <button className="btn primary" onClick={run} disabled={running || !selectedSuite}>
              {running ? 'Running benchmark...' : 'Run Benchmark'}
            </button>
            <button className="btn ghost" onClick={load}>Refresh</button>
          </div>
          <div className="divider" />
          <form onSubmit={createSuite}>
            <div className="card-title" style={{ fontSize: 14 }}>Create Draft Suite</div>
            <div className="row" style={{ marginTop: 8 }}>
              <input
                className="input"
                style={{ flex: 1 }}
                placeholder="Suite name..."
                value={newSuiteName}
                onChange={(e) => setNewSuiteName(e.target.value)}
              />
              <button className="btn" type="submit">Create</button>
            </div>
          </form>
        </div>

        <div className="card card-pad">
          <h2 className="card-title">Available Suites</h2>
          <p className="card-sub" style={{ marginBottom: 12 }}>Curated and controlled-challenge suites stored in the database.</p>
          {loading ? (
            <div className="skeleton" style={{ width: '80%' }} />
          ) : suites.length === 0 ? (
            <div className="empty">No suites found.</div>
          ) : (
            <div className="list">
              {suites.map((s) => (
                <div key={s.id} className="finding">
                  <div className="spread">
                    <div style={{ fontWeight: 600 }}>{s.name}</div>
                    <span className="pill neutral">v{s.version}</span>
                  </div>
                  <div className="muted small" style={{ marginTop: 6 }}>{s.description}</div>
                  <div className="spread" style={{ marginTop: 8 }}>
                    <div className="row">
                      <span className="pill neutral">{s.case_count} cases</span>
                      <span className="pill neutral">{s.provenance_class}</span>
                      <span className={`pill ${s.frozen ? 'good' : 'warn'}`}>{s.frozen ? 'frozen' : 'draft'}</span>
                    </div>
                    {!s.frozen && s.case_count > 0 && (
                      <button className="btn ghost" onClick={() => freeze(s.id)}>Freeze</button>
                    )}
                  </div>
                  {s.suite_sha256 && (
                    <div className="mono small muted" style={{ marginTop: 6 }}>sha256: {s.suite_sha256.slice(0, 16)}…</div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="card card-pad">
        <h2 className="card-title">Benchmark Runs</h2>
        <p className="card-sub" style={{ marginBottom: 12 }}>Recent benchmark executions and aggregate metrics.</p>
        {runs.length === 0 ? (
          <div className="empty">No benchmark runs yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr><th>Run</th><th>Status</th><th>Model</th><th>Cases</th><th>Precision</th><th>Recall</th><th>F1</th><th>FPR</th><th>Created</th></tr>
              </thead>
              <tbody>
                {runs.map((r) => {
                  const o = r.metrics?.overall || {}
                  return (
                    <tr key={r.id}>
                      <td><Link to={`/benchmarks/runs/${r.id}`} style={{ color: '#8dc0ff' }} className="mono small">{r.id.slice(0, 8)}…</Link></td>
                      <td><span className={`pill ${statusTone(r.status)}`}>{r.status}</span></td>
                      <td className="muted small">{r.provider} / <span className="mono">{r.model_name}</span></td>
                      <td>{r.completed_cases}/{r.total_cases}</td>
                      <td>{pct(o.precision)}</td>
                      <td>{pct(o.recall)}</td>
                      <td>{pct(o.f1)}</td>
                      <td>{pct(o.false_positive_rate)}</td>
                      <td className="muted small">{fmtDate(r.created_at)}</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
