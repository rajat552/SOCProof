import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import ScoreBadge from '../components/ScoreBadge'
import { api, fmtDate, type JobStatus } from '../lib/api'

function pct(v: number | null | undefined) {
  if (v === null || v === undefined || Number.isNaN(v)) return '—'
  return `${(v * 100).toFixed(1)}%`
}

function provenanceBadge(prov: string) {
  const norm = (prov || '').toLowerCase()
  if (norm === 'injected' || norm === 'controlled_challenge') {
    return { label: 'controlled_challenge', tone: 'warn' }
  }
  if (norm === 'natural' || norm === 'blind_eval') {
    return { label: 'blind_eval', tone: 'info' }
  }
  return { label: prov || 'curated', tone: 'neutral' }
}

const SAMPLE_CASES_JSON = JSON.stringify(
  [
    {
      case_key: 'CUSTOM-001',
      title: 'Custom PowerShell C2 Challenge',
      category: 'hallucinated_ioc',
      provenance: 'curated',
      case_kind: 'natural',
      language: 'en',
      input_event: {
        event_id: 'evt-custom-1',
        host: 'WKS-09',
        process_name: 'powershell.exe',
        command_line: 'powershell.exe -EncodedCommand SQBFAFgA',
        destination_ip: '198.51.100.44',
      },
      expected: {
        should_flag: false,
        disposition: 'true_positive',
        severity: 'high',
      },
      notes: 'Imported custom benchmark case',
    },
  ],
  null,
  2,
)

export default function Benchmarks() {
  const [suites, setSuites] = useState<any[]>([])
  const [runs, setRuns] = useState<any[]>([])
  const [modelsInfo, setModelsInfo] = useState<any>(null)

  const [selectedSuite, setSelectedSuite] = useState('')
  const [provider, setProvider] = useState('mock')
  const [modelName, setModelName] = useState('mock-soc-analyst-v1')
  const [promptProfile, setPromptProfile] = useState('default')
  const [asyncMode, setAsyncMode] = useState(false)
  const [baseUrl, setBaseUrl] = useState('')
  const [apiKey, setApiKey] = useState('')
  const [externalConfirmed, setExternalConfirmed] = useState(false)

  const [newSuiteName, setNewSuiteName] = useState('')
  const [newSuiteDesc, setNewSuiteDesc] = useState('')
  const [newSuiteProv, setNewSuiteProv] = useState<'curated' | 'natural' | 'injected' | 'mixed'>('curated')

  const [activeJob, setActiveJob] = useState<JobStatus | null>(null)
  const pollTimerRef = useRef<number | null>(null)

  const [importModalSuite, setImportModalSuite] = useState<any>(null)
  const [casesJsonText, setCasesJsonText] = useState(SAMPLE_CASES_JSON)
  const [importingCases, setImportingCases] = useState(false)

  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const [s, r, m] = await Promise.allSettled([api.listSuites(), api.listBenchmarkRuns(), api.models()])
      if (s.status === 'fulfilled') {
        const list = s.value.data || []
        setSuites(list)
        setSelectedSuite((prev) => {
          if (prev && list.some((x: any) => x.id === prev)) return prev
          const frozenFirst = list.find((x: any) => x.frozen) || list[0]
          return frozenFirst ? frozenFirst.id : ''
        })
      } else {
        setError(s.reason?.message || 'Failed to load suites')
      }
      if (r.status === 'fulfilled') setRuns(r.value.data || [])
      if (m.status === 'fulfilled') setModelsInfo(m.value.data)
    } catch (e: any) {
      setError(e?.message || 'Failed to load benchmarks')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
    return () => {
      if (pollTimerRef.current) window.clearInterval(pollTimerRef.current)
    }
  }, [load])

  useEffect(() => {
    if (!importModalSuite) return
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape' && !importingCases) setImportModalSuite(null)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [importModalSuite, importingCases])

  function startJobPolling(jobId: string) {
    if (pollTimerRef.current) window.clearInterval(pollTimerRef.current)
    const pollOnce = async () => {
      try {
        const res = await api.getJob(jobId)
        const job = res.data
        setActiveJob(job)
        if (job.status === 'succeeded' || job.status === 'failed' || job.status === 'cancelled') {
          if (pollTimerRef.current) {
            window.clearInterval(pollTimerRef.current)
            pollTimerRef.current = null
          }
          setRunning(false)
          await load()
        }
      } catch (e: any) {
        setError(e?.message || 'Job status polling failed')
        if (pollTimerRef.current) {
          window.clearInterval(pollTimerRef.current)
          pollTimerRef.current = null
        }
        setRunning(false)
      }
    }
    pollOnce()
    pollTimerRef.current = window.setInterval(pollOnce, 1200)
  }

  async function cancelActiveJob() {
    if (!activeJob) return
    try {
      const res = await api.cancelJob(activeJob.id)
      setActiveJob((prev) => (prev ? { ...prev, status: res.data.status } : null))
      if (pollTimerRef.current) {
        window.clearInterval(pollTimerRef.current)
        pollTimerRef.current = null
      }
      setRunning(false)
      await load()
    } catch (e: any) {
      setError(e?.message || 'Failed to cancel job')
    }
  }

  const isLocal = provider === 'mock' || provider === 'ollama'

  async function runBenchmark() {
    if (!selectedSuite) return
    if (!isLocal && !externalConfirmed) {
      setError('Please confirm external telemetry sharing before running a live cloud model benchmark.')
      return
    }
    setRunning(true)
    setError('')
    setMsg('')
    try {
      const payload: Record<string, any> = {
        suite_id: selectedSuite,
        provider: provider || undefined,
        model_name: modelName.trim() || undefined,
        prompt_profile: promptProfile,
        async_mode: asyncMode,
        external_sharing_confirmed: externalConfirmed,
      }
      if (!isLocal || provider === 'ollama') {
        if (baseUrl.trim()) payload.base_url = baseUrl.trim()
        if (apiKey.trim()) payload.api_key = apiKey.trim()
      }
      const res = await api.runBenchmark(payload)
      const data = res.data || {}
      const jobId = data.job_id || data.job?.id
      if (jobId) {
        setActiveJob(
          data.job || {
            id: jobId,
            job_type: 'benchmark_run',
            target_id: data.id || selectedSuite,
            status: 'queued',
            attempt_count: 0,
            max_attempts: 3,
            progress: 0,
            created_at: new Date().toISOString(),
          },
        )
        startJobPolling(jobId)
      } else {
        setRunning(false)
        setMsg('Benchmark run completed.')
        await load()
      }
    } catch (e: any) {
      setError(e?.message || 'Benchmark execution failed')
      setRunning(false)
    }
  }

  async function createSuite(e: React.FormEvent) {
    e.preventDefault()
    if (!newSuiteName.trim()) return
    setError('')
    setMsg('')
    try {
      await api.createSuite({
        name: newSuiteName.trim(),
        description: newSuiteDesc.trim() || undefined,
        provenance_class: newSuiteProv,
      })
      setNewSuiteName('')
      setNewSuiteDesc('')
      setMsg('Draft benchmark suite created. Import cases, then freeze to run.')
      await load()
    } catch (e: any) {
      setError(e?.message || 'Failed to create suite')
    }
  }

  async function freeze(suiteId: string) {
    setError('')
    setMsg('')
    try {
      await api.freezeSuite(suiteId)
      setMsg('Suite frozen with SHA-256 integrity hash. Ready to run.')
      await load()
    } catch (e: any) {
      setError(e?.message || 'Failed to freeze suite')
    }
  }

  async function submitImportCases(e: React.FormEvent) {
    e.preventDefault()
    if (!importModalSuite) return
    setError('')
    setImportingCases(true)
    try {
      const parsed = JSON.parse(casesJsonText)
      const casesArr = Array.isArray(parsed) ? parsed : parsed?.cases
      if (!Array.isArray(casesArr) || casesArr.length === 0) {
        throw new Error('Provide a non-empty JSON array of benchmark cases (or { "cases": [...] }).')
      }
      const res = await api.importSuiteCases(importModalSuite.id, casesArr)
      setMsg(`Imported ${res.data?.added ?? casesArr.length} case(s) into "${importModalSuite.name}".`)
      setImportModalSuite(null)
      await load()
    } catch (e: any) {
      setError(e?.message || 'Failed to import benchmark cases')
    } finally {
      setImportingCases(false)
    }
  }

  const providerModels = useMemo(() => {
    const list = (modelsInfo?.models || []).filter((m: any) => m.provider === provider)
    if (list.length > 0) return list
    if (provider === 'mock') {
      return [
        { model_name: 'mock-soc-analyst-v1', label: 'mock-soc-analyst-v1 (Clean Baseline)' },
        { model_name: 'mock-vulnerable-soc-v1', label: 'mock-vulnerable-soc-v1 (Vulnerable Baseline)' },
      ]
    }
    return []
  }, [modelsInfo, provider])

  return (
    <div className="stack" style={{ gap: 18 }}>
      <div className="page-head" style={{ marginBottom: 4 }}>
        <div>
          <h1 className="page-title">Benchmarks &amp; Controlled Challenges</h1>
          <p className="page-desc">
            Run frozen controlled-challenge and blind evaluation suites across clean, vulnerable, or live models. Natural and injected test tracks are scored separately with honest provenance.
          </p>
        </div>
        <Link className="btn ghost" to="/datasets">Inspect Datasets</Link>
      </div>

      {error && <div className="notice bad">{error}</div>}
      {msg && <div className="notice good">{msg}</div>}

      {/* Active Async Job Progress Banner */}
      {activeJob && (
        <div className="card card-pad">
          <div className="spread" style={{ marginBottom: 10 }}>
            <div>
              <h2 className="card-title" style={{ margin: 0 }}>
                Background Benchmark Job <span className="mono small">{activeJob.id.slice(0, 8)}</span>
              </h2>
              <p className="card-sub">
                Status: <strong>{activeJob.status}</strong> • Attempt {activeJob.attempt_count}/{activeJob.max_attempts}
              </p>
            </div>
            <div className="row">
              <ScoreBadge kind="status" value={activeJob.status} />
              {(activeJob.status === 'queued' || activeJob.status === 'running') && (
                <button type="button" className="btn sm danger" onClick={cancelActiveJob}>
                  Cancel Job
                </button>
              )}
            </div>
          </div>
          <div className="bar-track" style={{ height: 12 }}>
            <div
              className="bar-fill"
              style={{
                width: `${Math.max(4, Math.min(100, Number(activeJob.progress ?? 0)))}%`,
                background: activeJob.status === 'failed' ? 'var(--bad)' : activeJob.status === 'succeeded' ? 'var(--good)' : 'var(--accent)',
              }}
            />
          </div>
          <div className="spread small muted" style={{ marginTop: 6 }}>
            <span>{Math.round(Number(activeJob.progress ?? 0))}% complete</span>
            {activeJob.error_message && <span style={{ color: 'var(--bad-text)' }}>{activeJob.error_message}</span>}
          </div>
        </div>
      )}

      <div className="grid grid-2" style={{ gap: 16 }}>
        {/* Left: Runner + Create Draft Suite */}
        <div className="card card-pad">
          <h2 className="card-title">Run a Frozen Benchmark</h2>
          <p className="card-sub" style={{ marginBottom: 14 }}>
            Choose a frozen suite, target provider/model, and execution mode.
          </p>

          <div className="field">
            <label htmlFor="bench-suite">Frozen Suite</label>
            <select id="bench-suite" className="input" value={selectedSuite} onChange={(e) => setSelectedSuite(e.target.value)}>
              {suites.map((s) => (
                <option key={s.id} value={s.id} disabled={!s.frozen}>
                  {s.name} ({s.case_count} cases • {s.provenance_class}{s.frozen ? '' : ' • draft'})
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-3" style={{ gap: 10 }}>
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="bench-provider">Provider</label>
              <select
                id="bench-provider"
                className="input"
                value={provider}
                onChange={(e) => {
                  const p = e.target.value
                  setProvider(p)
                  setExternalConfirmed(false)
                  const first = (modelsInfo?.models || []).find((m: any) => m.provider === p)
                  setModelName(p === 'mock' ? 'mock-soc-analyst-v1' : first?.model_name || '')
                }}
              >
                <option value="mock">mock (Local)</option>
                <option value="ollama">ollama (Local)</option>
                <option value="gemini">gemini</option>
                <option value="groq">groq</option>
                <option value="openrouter">openrouter</option>
                <option value="openai">openai</option>
                <option value="openai_compatible">openai_compatible</option>
              </select>
            </div>
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="bench-model">Model</label>
              {providerModels.length > 0 ? (
                <select id="bench-model" className="input" value={modelName} onChange={(e) => setModelName(e.target.value)}>
                  {providerModels.map((m: any) => (
                    <option key={m.model_name} value={m.model_name}>{m.label || m.model_name}</option>
                  ))}
                </select>
              ) : (
                <input
                  id="bench-model"
                  className="input mono"
                  value={modelName}
                  onChange={(e) => setModelName(e.target.value)}
                  placeholder="model identifier"
                />
              )}
            </div>
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="bench-prompt">Prompt Profile</label>
              <select id="bench-prompt" className="input" value={promptProfile} onChange={(e) => setPromptProfile(e.target.value)}>
                <option value="default">default</option>
                <option value="strict">strict</option>
                <option value="hindi_bilingual">hindi_bilingual</option>
              </select>
            </div>
          </div>

          {provider !== 'mock' && (
            <div className="grid grid-2" style={{ gap: 10, marginTop: 12 }}>
              <div className="field" style={{ marginBottom: 0 }}>
                <label htmlFor="bench-baseurl">Base URL (optional)</label>
                <input id="bench-baseurl" className="input mono" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="Provider endpoint" />
              </div>
              <div className="field" style={{ marginBottom: 0 }}>
                <label htmlFor="bench-apikey">API Key (memory only)</label>
                <input id="bench-apikey" type="password" className="input mono" value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder="Optional override" autoComplete="off" />
              </div>
            </div>
          )}

          <div className="stack" style={{ gap: 8, marginTop: 14, marginBottom: 14 }}>
            <label className="row" style={{ margin: 0, cursor: 'pointer', gap: 8 }}>
              <input
                type="checkbox"
                checked={asyncMode}
                onChange={(e) => setAsyncMode(e.target.checked)}
                style={{ width: 16, height: 16 }}
              />
              <span className="small"><strong>Async Worker Mode:</strong> Execute in background job queue with live progress polling.</span>
            </label>

            {!isLocal && (
              <label className="row" style={{ margin: 0, cursor: 'pointer', gap: 8 }}>
                <input
                  type="checkbox"
                  checked={externalConfirmed}
                  onChange={(e) => setExternalConfirmed(e.target.checked)}
                  style={{ width: 16, height: 16 }}
                />
                <span className="small">Confirm sending non-injected benchmark cases to external provider <code>{provider}</code>.</span>
              </label>
            )}
          </div>

          <div className="row">
            <button type="button" className="btn primary" onClick={runBenchmark} disabled={running || !selectedSuite}>
              {running ? 'Running benchmark...' : 'Run Benchmark'}
            </button>
            <button type="button" className="btn ghost" onClick={load}>Refresh</button>
          </div>

          <div className="divider" />

          <form onSubmit={createSuite}>
            <div className="card-title" style={{ fontSize: 14, marginBottom: 8 }}>Create Draft Suite</div>
            <div className="grid grid-2" style={{ gap: 10 }}>
              <div className="field" style={{ marginBottom: 8 }}>
                <label htmlFor="new-suite-name">Suite Name</label>
                <input
                  id="new-suite-name"
                  className="input"
                  placeholder="e.g. Custom SOC Regression Suite"
                  value={newSuiteName}
                  onChange={(e) => setNewSuiteName(e.target.value)}
                  required
                />
              </div>
              <div className="field" style={{ marginBottom: 8 }}>
                <label htmlFor="new-suite-prov">Provenance Track</label>
                <select
                  id="new-suite-prov"
                  className="input"
                  value={newSuiteProv}
                  onChange={(e) => setNewSuiteProv(e.target.value as any)}
                >
                  <option value="curated">curated</option>
                  <option value="natural">natural (blind eval)</option>
                  <option value="injected">injected (controlled challenge)</option>
                  <option value="mixed">mixed</option>
                </select>
              </div>
            </div>
            <div className="field" style={{ marginBottom: 10 }}>
              <label htmlFor="new-suite-desc">Suite Description</label>
              <input
                id="new-suite-desc"
                className="input"
                placeholder="Describe evaluation scope, failure categories, and target language parity..."
                value={newSuiteDesc}
                onChange={(e) => setNewSuiteDesc(e.target.value)}
              />
            </div>
            <button className="btn" type="submit">Create Draft Suite</button>
          </form>
        </div>

        {/* Right: Suites Catalog */}
        <div className="card card-pad">
          <h2 className="card-title">Available Suites ({suites.length})</h2>
          <p className="card-sub" style={{ marginBottom: 12 }}>
            Import JSON cases into draft suites, then freeze to lock SHA-256 suite integrity before benchmarking.
          </p>
          {loading ? (
            <div className="skeleton" style={{ width: '80%' }} />
          ) : suites.length === 0 ? (
            <div className="empty">No suites found.</div>
          ) : (
            <div className="list" style={{ maxHeight: 540, overflowY: 'auto' }}>
              {suites.map((s) => {
                const badge = provenanceBadge(s.provenance_class)
                return (
                  <div key={s.id} className="finding">
                    <div className="spread">
                      <div style={{ fontWeight: 700 }}>{s.name}</div>
                      <span className="pill neutral">v{s.version}</span>
                    </div>
                    {s.description && <div className="muted small" style={{ marginTop: 6 }}>{s.description}</div>}
                    <div className="spread" style={{ marginTop: 10 }}>
                      <div className="row" style={{ gap: 6 }}>
                        <span className="pill neutral">{s.case_count} cases</span>
                        <span className={`pill ${badge.tone}`}>{badge.label}</span>
                        <span className={`pill ${s.frozen ? 'good' : 'warn'}`}>{s.frozen ? 'frozen' : 'draft'}</span>
                      </div>
                      {!s.frozen && (
                        <div className="row" style={{ gap: 6 }}>
                          <button
                            type="button"
                            className="btn sm ghost"
                            onClick={() => {
                              setImportModalSuite(s)
                              setCasesJsonText(SAMPLE_CASES_JSON)
                            }}
                          >
                            Import Cases
                          </button>
                          {s.case_count > 0 && (
                            <button type="button" className="btn sm primary" onClick={() => freeze(s.id)}>
                              Freeze
                            </button>
                          )}
                        </div>
                      )}
                    </div>
                    {s.suite_sha256 && (
                      <div className="mono small muted" style={{ marginTop: 6 }}>
                        sha256: {s.suite_sha256.slice(0, 16)}…
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </div>

      {/* Benchmark Runs Table */}
      <div className="card card-pad">
        <h2 className="card-title">Benchmark Runs ({runs.length})</h2>
        <p className="card-sub" style={{ marginBottom: 12 }}>
          Recent benchmark executions, execution provenance, and aggregate verification scores.
        </p>
        {runs.length === 0 ? (
          <div className="empty">No benchmark runs yet.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Run</th>
                  <th>Status</th>
                  <th>Model / Execution Mode</th>
                  <th>Cases</th>
                  <th>Precision</th>
                  <th>Recall</th>
                  <th>F1</th>
                  <th>FPR</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((r) => {
                  const o = r.metrics?.overall || {}
                  return (
                    <tr key={r.id}>
                      <td>
                        <Link to={`/benchmarks/${r.id}`} style={{ color: 'var(--accent)', fontWeight: 600 }} className="mono small">
                          {r.id.slice(0, 8)}…
                        </Link>
                      </td>
                      <td><ScoreBadge kind="status" value={r.status} /></td>
                      <td className="small">
                        <span className="mono">{r.model_name}</span>
                        <div className="muted small">{r.execution_mode || r.provider}</div>
                      </td>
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

      {/* JSON Case Import Modal */}
      {importModalSuite && (
        <div
          className="modal-backdrop"
          onClick={() => {
            if (!importingCases) setImportModalSuite(null)
          }}
        >
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="import-cases-title"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="spread" style={{ marginBottom: 12 }}>
              <div>
                <h2 id="import-cases-title" className="section-title" style={{ margin: 0 }}>
                  Import Benchmark Cases
                </h2>
                <p className="card-sub">Suite: <strong>{importModalSuite.name}</strong></p>
              </div>
              <button
                type="button"
                className="btn sm ghost"
                onClick={() => setImportModalSuite(null)}
                disabled={importingCases}
              >
                Close (Esc)
              </button>
            </div>

            <form onSubmit={submitImportCases}>
              <div className="field">
                <div className="spread" style={{ marginBottom: 6 }}>
                  <label htmlFor="import-cases-json" style={{ margin: 0 }}>Cases JSON Array</label>
                  <button
                    type="button"
                    className="btn sm ghost"
                    onClick={() => setCasesJsonText(SAMPLE_CASES_JSON)}
                  >
                    Reset Template
                  </button>
                </div>
                <textarea
                  id="import-cases-json"
                  value={casesJsonText}
                  onChange={(e) => setCasesJsonText(e.target.value)}
                  style={{ minHeight: 260 }}
                  spellCheck={false}
                />
              </div>
              <div className="row" style={{ justifyContent: 'flex-end' }}>
                <button type="button" className="btn ghost" onClick={() => setImportModalSuite(null)} disabled={importingCases}>
                  Cancel
                </button>
                <button type="submit" className="btn primary" disabled={importingCases}>
                  {importingCases ? 'Importing...' : 'Import Cases'}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  )
}
