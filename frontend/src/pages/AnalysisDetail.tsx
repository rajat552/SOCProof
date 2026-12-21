import { useEffect, useState } from 'react'
import { useParams } from 'react-router-dom'
import { api, fmtDate, statusTone } from '../lib/api'

type TabId = 'summary' | 'evidence' | 'investigation' | 'findings' | 'provenance'

export default function AnalysisDetail() {
  const { id = '' } = useParams()
  const [analysis, setAnalysis] = useState<any>(null)
  const [run, setRun] = useState<any>(null)
  const [modelsInfo, setModelsInfo] = useState<any>(null)
  const [selectedProvider, setSelectedProvider] = useState('')
  const [selectedModel, setSelectedModel] = useState('')
  const [promptProfile, setPromptProfile] = useState('default')
  const [activeTab, setActiveTab] = useState<TabId>('findings')
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')
  const [filter, setFilter] = useState('all')
  const [drawerFinding, setDrawerFinding] = useState<any>(null)
  const [reviewNote, setReviewNote] = useState('')

  async function load(selectLatest = true) {
    setLoading(true)
    setError('')
    try {
      const [r, m] = await Promise.all([api.getAnalysis(id), api.models()])
      setAnalysis(r.data)
      setModelsInfo(m.data)
      if (!selectedProvider && m.data?.models?.[0]) {
        setSelectedProvider(m.data.models[0].provider)
        setSelectedModel(m.data.models[0].model_name)
      }
      const latest = (r.data.runs || [])[0]
      if (selectLatest && latest) {
        const rr = await api.getRun(latest.id)
        setRun(rr.data)
      } else if (!latest) {
        setRun(null)
      }
    } catch (e: any) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [id])

  async function doRun() {
    setRunning(true)
    setError('')
    try {
      const r = await api.runModel(id, {
        provider: selectedProvider || undefined,
        model_name: selectedModel || undefined,
        prompt_profile: promptProfile,
      })
      setRun(r.data)
      await load(false)
    } catch (e: any) {
      setError(e.message)
    } finally {
      setRunning(false)
    }
  }

  async function doReverify() {
    if (!run) return
    setRunning(true)
    setError('')
    try {
      const r = await api.reverifyRun(run.id)
      setRun(r.data)
      await load(false)
    } catch (e: any) {
      setError(e.message)
    } finally {
      setRunning(false)
    }
  }

  async function openRun(runId: string) {
    try {
      const r = await api.getRun(runId)
      setRun(r.data)
    } catch (e: any) {
      setError(e.message)
    }
  }

  async function openDrawer(findingId: string) {
    try {
      const r = await api.getFinding(findingId)
      setDrawerFinding(r.data)
      setReviewNote(r.data.reviewer_note || '')
    } catch (e: any) {
      setError(e.message)
    }
  }

  async function submitReview(findingId: string, status: string) {
    if (status === 'disputed' && !reviewNote.trim()) {
      setError('A rationale note is required when disputing a finding.')
      return
    }
    setError('')
    try {
      await api.reviewFinding(findingId, { review_status: status, reviewer_note: reviewNote })
      if (run) await openRun(run.id)
      if (drawerFinding?.id === findingId) await openDrawer(findingId)
    } catch (e: any) {
      setError(e.message)
    }
  }

  if (loading) {
    return (
      <div className="stack">
        <div className="skeleton" style={{ width: '45%', height: 28 }} />
        <div className="skeleton" style={{ width: '100%', height: 140 }} />
      </div>
    )
  }
  if (error && !analysis) return <div className="notice bad">{error}</div>
  if (!analysis) return <div className="notice bad">Analysis not found.</div>

  const findings = (run?.findings || []).filter((f: any) => (filter === 'all' ? true : f.status === filter))
  const counts = (run?.findings || []).reduce((acc: any, f: any) => {
    acc[f.status] = (acc[f.status] || 0) + 1
    return acc
  }, {})

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">{analysis.title}</h1>
          <p className="page-desc">
            Analysis <span className="mono">{analysis.id.slice(0, 8)}</span> • source {analysis.source_type} • lang {analysis.language || 'en'} • created {fmtDate(analysis.created_at)}
          </p>
        </div>
        <div className="row">
          <select
            aria-label="Select Model"
            className="input"
            style={{ width: 'auto' }}
            value={`${selectedProvider}::${selectedModel}`}
            onChange={(e) => {
              const [p, m] = e.target.value.split('::')
              setSelectedProvider(p)
              setSelectedModel(m)
            }}
          >
            {(modelsInfo?.models || []).map((m: any) => (
              <option key={`${m.provider}::${m.model_name}`} value={`${m.provider}::${m.model_name}`}>
                {m.label}
              </option>
            ))}
          </select>
          <select
            aria-label="Select Prompt Profile"
            className="input"
            style={{ width: 'auto' }}
            value={promptProfile}
            onChange={(e) => setPromptProfile(e.target.value)}
          >
            {(modelsInfo?.prompt_profiles || [{ name: 'default' }, { name: 'strict' }]).map((p: any) => (
              <option key={p.name} value={p.name}>Prompt: {p.name}</option>
            ))}
          </select>
          <button className="btn primary" onClick={doRun} disabled={running}>
            {running ? 'Running...' : 'Run Model & Verify'}
          </button>
          {run && (
            <button className="btn" onClick={doReverify} disabled={running}>
              Re-verify
            </button>
          )}
        </div>
      </div>

      {error && <div className="notice bad" style={{ marginBottom: 16 }}>{error}</div>}

      {run && (
        <div className="spread" style={{ marginBottom: 14 }}>
          <span className={run.is_simulated ? 'provenance-sim' : 'provenance-live'}>
            {run.is_simulated
              ? 'SIMULATED — NOT A LIVE MODEL RUN'
              : `LIVE MODEL RUN — ${run.provider} / ${run.model_name}`}
          </span>
          <div className="row">
            <a className="btn ghost" href={api.exportRunUrl(run.id, 'json')} download>Export JSON</a>
            <a className="btn ghost" href={api.exportRunUrl(run.id, 'csv')} download>Export CSV</a>
            <a className="btn ghost" href={api.exportRunUrl(run.id, 'markdown')} download>Export Markdown</a>
          </div>
        </div>
      )}

      <div className="grid grid-4" style={{ marginBottom: 16 }}>
        <div className="card metric">
          <div className="metric-label">Analysis Status</div>
          <div style={{ marginTop: 8 }}><span className={`pill ${statusTone(analysis.status)}`}>{analysis.status}</span></div>
          <div className="metric-meta">Classification: {analysis.data_classification || 'demo'}</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Model Runs</div>
          <div className="metric-value">{(analysis.runs || []).length}</div>
          <div className="metric-meta">Immutable run history</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Flagged Findings</div>
          <div className="metric-value">{(counts.unsupported || 0) + (counts.contradicted || 0)}</div>
          <div className="metric-meta">Unsupported or contradicted</div>
        </div>
        <div className="card metric">
          <div className="metric-label">Supported Checks</div>
          <div className="metric-value">{counts.supported || 0}</div>
          <div className="metric-meta">Total findings: {run?.findings?.length || 0}</div>
        </div>
      </div>

      <div className="tabs" role="tablist" aria-label="Analysis Views">
        {([
          ['findings', 'Verification Findings'],
          ['summary', 'Summary & Runs'],
          ['evidence', 'Original Evidence'],
          ['investigation', 'AI Investigation'],
          ['provenance', 'Provenance'],
        ] as [TabId, string][]).map(([tid, label]) => (
          <button
            key={tid}
            role="tab"
            aria-selected={activeTab === tid}
            className={`tab ${activeTab === tid ? 'active' : ''}`}
            onClick={() => setActiveTab(tid)}
          >
            {label}
          </button>
        ))}
      </div>

      {activeTab === 'findings' && (
        <div className="card card-pad">
          <div className="spread" style={{ marginBottom: 12 }}>
            <div>
              <h2 className="section-title" style={{ margin: 0 }}>Verification Findings</h2>
              <p className="card-sub">Evidence-backed checks for IOCs, ATT&amp;CK mappings, severity, atomic claims, and recommendation safety.</p>
            </div>
            {run && (
              <div className="row">
                <span className="pill neutral">all {(run.findings || []).length}</span>
                <span className="pill bad">unsupported {counts.unsupported || 0}</span>
                <span className="pill bad">contradicted {counts.contradicted || 0}</span>
                <span className="pill good">supported {counts.supported || 0}</span>
                <span className="pill warn">not assessable {counts.not_assessable || 0}</span>
              </div>
            )}
          </div>

          <div className="tabs">
            {['all', 'unsupported', 'contradicted', 'supported', 'not_assessable'].map((s) => (
              <button key={s} className={`tab ${filter === s ? 'active' : ''}`} onClick={() => setFilter(s)}>{s}</button>
            ))}
          </div>

          {!run ? (
            <div className="empty">Run the model to generate findings.</div>
          ) : findings.length === 0 ? (
            <div className="empty">No findings for this filter.</div>
          ) : (
            <div className="list">
              {findings.map((f: any) => (
                <div key={f.id} className="finding">
                  <div className="finding-head">
                    <div>
                      <div className="row" style={{ marginBottom: 6 }}>
                        <span className={`pill ${statusTone(f.status)}`}>{f.status}</span>
                        <span className="pill neutral">{f.category}</span>
                        <span className="pill neutral">sev: {f.severity}</span>
                        {f.requires_human_review && <span className="pill warn">human review</span>}
                      </div>
                      <h3 className="finding-title">{f.title}</h3>
                      <div className="finding-meta">
                        claim {f.claim_id || '—'} • reason <span className="mono">{f.reason_code}</span>{' '}
                        {f.field_path ? <>• field <span className="mono">{f.field_path}</span></> : null}
                      </div>
                    </div>
                    <div className="row">
                      <button className="btn ghost" onClick={() => openDrawer(f.id)}>Inspect &amp; Review</button>
                    </div>
                  </div>
                  <div className="finding-body">
                    {f.claim_text && <p><strong>Claim:</strong> <span className="mono">{f.claim_text}</span></p>}
                    <p><strong>Explanation:</strong> {f.explanation}</p>
                    {f.recommendation && <p><strong>Recommendation:</strong> {f.recommendation}</p>}
                    <div className="muted small" style={{ marginTop: 8 }}>
                      Review: <span className="mono">{f.review_status}</span>{f.reviewer_note ? ` — ${f.reviewer_note}` : ''}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {activeTab === 'summary' && (
        <div className="card card-pad">
          <h2 className="section-title">Model Run History</h2>
          {(analysis.runs || []).length === 0 ? (
            <div className="empty">No runs yet. Click &quot;Run Model &amp; Verify&quot;.</div>
          ) : (
            <div className="list">
              {(analysis.runs || []).map((r: any) => (
                <div
                  key={r.id}
                  className="finding"
                  style={{ cursor: 'pointer', borderColor: run?.id === r.id ? '#4d74b3' : undefined }}
                  onClick={() => openRun(r.id)}
                >
                  <div className="spread">
                    <div>
                      <div style={{ fontWeight: 600 }}>
                        {r.provider} / <span className="mono">{r.model_name}</span> ({r.prompt_profile})
                      </div>
                      <div className="muted small">{fmtDate(r.created_at)} • {r.latency_ms ?? '—'} ms</div>
                    </div>
                    <div className="row">
                      <span className={`pill ${r.is_simulated ? 'warn' : 'good'}`}>{r.is_simulated ? 'simulated' : 'live'}</span>
                      <span className={`pill ${statusTone(r.status)}`}>{r.status}</span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {activeTab === 'evidence' && (
        <div className="split">
          <div className="card card-pad">
            <h2 className="section-title">Canonical Event</h2>
            <pre className="pre">{JSON.stringify(analysis.canonical_event, null, 2)}</pre>
          </div>
          <div className="card card-pad">
            <h2 className="section-title">Raw Input</h2>
            <pre className="pre">{analysis.raw_input}</pre>
          </div>
        </div>
      )}

      {activeTab === 'investigation' && (
        <div className="card card-pad">
          <h2 className="section-title">Normalized AI Investigation Report</h2>
          {!run ? (
            <div className="empty">Select or execute a run first.</div>
          ) : (
            <>
              {run.error_message && <div className="notice bad" style={{ marginBottom: 12 }}>{run.error_message}</div>}
              <pre className="pre">{JSON.stringify(run.parsed_report, null, 2)}</pre>
            </>
          )}
        </div>
      )}

      {activeTab === 'provenance' && (
        <div className="card card-pad">
          <h2 className="section-title">Reproducibility &amp; Provenance</h2>
          {!run ? (
            <div className="empty">Select or execute a run first.</div>
          ) : (
            <div className="kv">
              <div className="k">Run ID</div><div className="mono small">{run.id}</div>
              <div className="k">Provenance</div><div>{run.is_simulated ? 'Simulated (Mock)' : 'Live Provider'}</div>
              <div className="k">Provider / Model</div><div className="mono">{run.provider} / {run.model_name}</div>
              <div className="k">Prompt Profile</div><div className="mono small">{run.prompt_profile} ({run.prompt_version})</div>
              <div className="k">Prompt SHA-256</div><div className="mono small">{run.prompt_sha256 || '—'}</div>
              <div className="k">Input SHA-256</div><div className="mono small">{run.input_sha256 || analysis.input_hash}</div>
              <div className="k">Output SHA-256</div><div className="mono small">{run.output_sha256 || '—'}</div>
              <div className="k">ATT&amp;CK Snapshot</div><div className="mono small">{run.attack_snapshot_version || '—'}</div>
              <div className="k">Verifier Version</div><div className="mono small">{run.verifier_version}</div>
              <div className="k">Latency</div><div>{run.latency_ms ?? '—'} ms</div>
            </div>
          )}
        </div>
      )}

      {drawerFinding && (
        <div className="drawer-backdrop" onClick={() => setDrawerFinding(null)}>
          <div className="drawer" role="dialog" aria-label="Finding Detail" onClick={(e) => e.stopPropagation()}>
            <div className="spread" style={{ marginBottom: 14 }}>
              <h2 className="section-title" style={{ margin: 0 }}>Finding Detail</h2>
              <button className="btn ghost" onClick={() => setDrawerFinding(null)}>Close</button>
            </div>
            <div className="row" style={{ marginBottom: 12 }}>
              <span className={`pill ${statusTone(drawerFinding.status)}`}>{drawerFinding.status}</span>
              <span className="pill neutral">{drawerFinding.category}</span>
              <span className="pill neutral">sev: {drawerFinding.severity}</span>
            </div>
            <h3 style={{ margin: '0 0 8px' }}>{drawerFinding.title}</h3>
            <p className="muted small">Reason code: <span className="mono">{drawerFinding.reason_code}</span></p>
            {drawerFinding.claim_text && (
              <div className="field">
                <label>Claim / IOC</label>
                <div className="pre" style={{ maxHeight: 120 }}>{drawerFinding.claim_text}</div>
              </div>
            )}
            <div className="field">
              <label>Explanation</label>
              <div className="notice">{drawerFinding.explanation}</div>
            </div>
            {drawerFinding.evidence && (
              <div className="field">
                <label>Evidence Details</label>
                <pre className="pre" style={{ maxHeight: 200 }}>{JSON.stringify(drawerFinding.evidence, null, 2)}</pre>
              </div>
            )}
            <div className="divider" />
            <h3 style={{ margin: '0 0 10px', fontSize: 15 }}>Human Adjudication</h3>
            <div className="field">
              <label htmlFor="review-note">Rationale (required for dispute)</label>
              <input
                id="review-note"
                className="input"
                value={reviewNote}
                onChange={(e) => setReviewNote(e.target.value)}
                placeholder="Explain acceptance or dispute..."
              />
            </div>
            <div className="row" style={{ marginBottom: 14 }}>
              <button className="btn primary" onClick={() => submitReview(drawerFinding.id, 'accepted')}>Accept</button>
              <button className="btn danger" onClick={() => submitReview(drawerFinding.id, 'disputed')}>Dispute</button>
            </div>
            {(drawerFinding.reviews || []).length > 0 && (
              <div>
                <div className="muted small" style={{ marginBottom: 6 }}>Review History</div>
                <div className="list">
                  {drawerFinding.reviews.map((rv: any) => (
                    <div key={rv.id} className="finding">
                      <div className="spread small">
                        <strong>{rv.reviewer_name}</strong>
                        <span className="pill neutral">{rv.review_status}</span>
                      </div>
                      {rv.rationale && <div className="small" style={{ marginTop: 4 }}>{rv.rationale}</div>}
                      <div className="muted small" style={{ marginTop: 4 }}>{fmtDate(rv.created_at)}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
