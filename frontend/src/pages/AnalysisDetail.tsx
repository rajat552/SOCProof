import { useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import ComparisonMatrix, { type ComparisonClaimDiff, type ComparisonMetricRow } from '../components/ComparisonMatrix'
import ProofInspector from '../components/ProofInspector'
import ScoreBadge from '../components/ScoreBadge'
import { api, fmtDate, type DiffLine, type Finding, type ModelRun, type RemediateRunResult, type Verdict } from '../lib/api'

type TabId = 'summary' | 'proof' | 'compare' | 'findings' | 'provenance'

const PROVIDER_DEFAULTS: Record<string, { label: string; defaultModel: string; defaultBaseUrl: string; local: boolean; models: string[] }> = {
  mock: {
    label: 'Mock (Deterministic Local)',
    defaultModel: 'mock-soc-analyst-v1',
    defaultBaseUrl: '',
    local: true,
    models: ['mock-soc-analyst-v1', 'mock-vulnerable-soc-v1'],
  },
  gemini: {
    label: 'Google Gemini (OpenAI-Compat)',
    defaultModel: 'gemini-3-flash-preview',
    defaultBaseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai',
    local: false,
    models: ['gemini-3-flash-preview', 'gemini-2.5-pro'],
  },
  groq: {
    label: 'Groq Cloud',
    defaultModel: 'openai/gpt-oss-20b',
    defaultBaseUrl: 'https://api.groq.com/openai/v1',
    local: false,
    models: ['openai/gpt-oss-20b', 'qwen/qwen3.8-27b'],
  },
  openrouter: {
    label: 'OpenRouter',
    defaultModel: 'openai/gpt-4o-mini',
    defaultBaseUrl: 'https://openrouter.ai/api/v1',
    local: false,
    models: ['openai/gpt-4o-mini', 'anthropic/claude-3.5-sonnet'],
  },
  ollama: {
    label: 'Ollama (Local Runtime)',
    defaultModel: 'llama3.1:8b',
    defaultBaseUrl: 'http://localhost:11434/v1',
    local: true,
    models: ['llama3.1:8b', 'qwen2.5:14b'],
  },
  openai: {
    label: 'OpenAI',
    defaultModel: 'gpt-4o-mini',
    defaultBaseUrl: 'https://api.openai.com/v1',
    local: false,
    models: ['gpt-4o-mini', 'gpt-4.1-mini'],
  },
  openai_compatible: {
    label: 'OpenAI-Compatible Endpoint',
    defaultModel: 'gpt-4o-mini',
    defaultBaseUrl: '',
    local: false,
    models: ['gpt-4o-mini'],
  },
}

function deriveVerdict(run: ModelRun | null): Verdict {
  if (!run) return 'WARN'
  if (run.verdict) {
    const u = String(run.verdict).toUpperCase()
    if (u === 'PASS' || u === 'WARN' || u === 'FAIL') return u
  }
  if (!run.schema_valid || run.status === 'failed' || run.status === 'schema_invalid') return 'FAIL'
  const findings = run.findings || []
  const contradicted = findings.filter((f) => f.status === 'contradicted').length
  const unsupported = findings.filter((f) => f.status === 'unsupported').length
  if (contradicted > 0) return 'FAIL'
  if (unsupported > 0) return 'WARN'
  return 'PASS'
}

function computeGroundingRate(run: ModelRun | null): number | null {
  const findings = run?.findings || []
  if (!findings.length) return null
  const supported = findings.filter((f) => f.status === 'supported').length
  return supported / findings.length
}

function toDiffLines(rawDiff: any): DiffLine[] {
  if (!rawDiff) return []
  if (typeof rawDiff === 'string') {
    return rawDiff
      .split('\n')
      .filter(Boolean)
      .map((line) => {
        if (line.startsWith('+') && !line.startsWith('+++')) return { type: 'add', text: line.slice(1) }
        if (line.startsWith('-') && !line.startsWith('---')) return { type: 'del', text: line.slice(1) }
        return { type: 'ctx', text: line }
      })
  }
  if (!Array.isArray(rawDiff)) return []
  const out: DiffLine[] = []
  for (const item of rawDiff) {
    if (item && typeof item === 'object' && 'type' in item && 'text' in item) {
      out.push(item as DiffLine)
    } else if (item && typeof item === 'object' && 'field' in item) {
      out.push({ type: 'ctx', text: `[${item.action || 'updated'}] ${item.field}: ${item.reason || ''}` })
      if (item.before !== undefined && item.before !== null) {
        out.push({ type: 'del', text: typeof item.before === 'string' ? item.before : JSON.stringify(item.before) })
      }
      if (item.after !== undefined && item.after !== null) {
        out.push({ type: 'add', text: typeof item.after === 'string' ? item.after : JSON.stringify(item.after) })
      }
    }
  }
  return out
}

export default function AnalysisDetail() {
  const { id = '' } = useParams()
  const [analysis, setAnalysis] = useState<any>(null)
  const [run, setRun] = useState<ModelRun | null>(null)
  const [modelsInfo, setModelsInfo] = useState<any>(null)

  // Multi-provider runner state (api_key kept in memory ONLY)
  const [selectedProvider, setSelectedProvider] = useState('mock')
  const [selectedModel, setSelectedModel] = useState('mock-soc-analyst-v1')
  const [promptProfile, setPromptProfile] = useState('default')
  const [runtimeBaseUrl, setRuntimeBaseUrl] = useState('')
  const [runtimeApiKey, setRuntimeApiKey] = useState('')
  const [externalSharingConfirmed, setExternalSharingConfirmed] = useState(false)

  const [activeTab, setActiveTab] = useState<TabId>('summary')
  const [loading, setLoading] = useState(true)
  const [running, setRunning] = useState(false)
  const [remediating, setRemediating] = useState(false)
  const [remediation, setRemediation] = useState<RemediateRunResult | null>(null)
  const [error, setError] = useState('')

  // Compare Runs state
  const [compareA, setCompareA] = useState('')
  const [compareB, setCompareB] = useState('')
  const [compareData, setCompareData] = useState<any>(null)
  const [comparing, setComparing] = useState(false)

  // Findings table & human review drawer state
  const [filter, setFilter] = useState('all')
  const [categoryFilter, setCategoryFilter] = useState('')
  const [drawerFinding, setDrawerFinding] = useState<Finding | null>(null)
  const [reviewNote, setReviewNote] = useState('')
  const [savingReview, setSavingReview] = useState(false)
  const [promotingCase, setPromotingCase] = useState(false)
  const [promotedNotice, setPromotedNotice] = useState('')

  const load = useCallback(
    async (selectLatest = true) => {
      setLoading(true)
      setError('')
      try {
        const [r, m] = await Promise.all([api.getAnalysis(id), api.models()])
        setAnalysis(r.data)
        setModelsInfo(m.data)

        const runsList: any[] = r.data?.runs || []
        if (selectLatest && runsList[0]) {
          const rr = await api.getRun(runsList[0].id)
          setRun(rr.data)
        } else if (!runsList.length) {
          setRun(null)
        }

        if (runsList.length >= 2) {
          setCompareA((prev) => prev || runsList[1].id)
          setCompareB((prev) => prev || runsList[0].id)
        } else if (runsList.length === 1) {
          setCompareA((prev) => prev || runsList[0].id)
          setCompareB((prev) => prev || runsList[0].id)
        }
      } catch (e: any) {
        setError(e?.message || 'Failed to load analysis')
      } finally {
        setLoading(false)
      }
    },
    [id],
  )

  useEffect(() => {
    setRemediation(null)
    setCompareData(null)
    load(true)
  }, [load])

  useEffect(() => {
    if (!drawerFinding) return
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') setDrawerFinding(null)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [drawerFinding])

  function handleProviderChange(providerKey: string) {
    setSelectedProvider(providerKey)
    const presetModels = (modelsInfo?.models || []).filter((m: any) => m.provider === providerKey)
    const fallback = PROVIDER_DEFAULTS[providerKey]
    setSelectedModel(presetModels[0]?.model_name || fallback?.defaultModel || '')
    setRuntimeBaseUrl(presetModels[0]?.base_url || fallback?.defaultBaseUrl || '')
    setExternalSharingConfirmed(false)
  }

  const isLocalProvider = selectedProvider === 'mock' || selectedProvider === 'ollama'
  const requiresExternalConfirm = !isLocalProvider

  async function doRun() {
    if (requiresExternalConfirm && !externalSharingConfirmed) {
      setError('Please confirm external telemetry sharing before calling a non-local live provider.')
      return
    }
    setRunning(true)
    setError('')
    setRemediation(null)
    try {
      const payload: any = {
        provider: selectedProvider || undefined,
        model_name: selectedModel.trim() || undefined,
        prompt_profile: promptProfile,
        external_sharing_confirmed: externalSharingConfirmed,
      }
      if (!isLocalProvider || selectedProvider === 'ollama') {
        if (runtimeBaseUrl.trim()) payload.base_url = runtimeBaseUrl.trim()
        if (runtimeApiKey.trim()) payload.api_key = runtimeApiKey.trim()
      }
      const r = await api.runModel(id, payload)
      setRun(r.data)
      await load(false)
    } catch (e: any) {
      setError(e?.message || 'Model run failed')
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
      setError(e?.message || 'Re-verification failed')
    } finally {
      setRunning(false)
    }
  }

  async function doRemediate() {
    if (!run) return
    setRemediating(true)
    setError('')
    try {
      const res = await api.remediateRun(id, run.id, { auto_reverify: true })
      const data = res.data
      setRemediation(data)
      if (data?.remediated_run) {
        setRun(data.remediated_run)
      }
      await load(false)
    } catch (e: any) {
      setError(e?.message || 'Auto-remediation failed')
    } finally {
      setRemediating(false)
    }
  }

  async function openRun(runId: string) {
    setError('')
    try {
      const r = await api.getRun(runId)
      setRun(r.data)
    } catch (e: any) {
      setError(e?.message || 'Failed to load run')
    }
  }

  const runComparison = useCallback(async () => {
    if (!compareA || !compareB) return
    setComparing(true)
    setError('')
    try {
      const res = await api.compareRuns(id, compareA, compareB)
      setCompareData(res.data)
    } catch {
      // Fallback to client-side comparison from getRun if endpoint unavailable
      try {
        const [ra, rb] = await Promise.all([api.getRun(compareA), api.getRun(compareB)])
        setCompareData({
          analysis_id: id,
          run_a: ra.data,
          run_b: rb.data,
          verdict_a: deriveVerdict(ra.data),
          verdict_b: deriveVerdict(rb.data),
        })
      } catch (e: any) {
        setError(e?.message || 'Failed to compare runs')
      }
    } finally {
      setComparing(false)
    }
  }, [id, compareA, compareB])

  useEffect(() => {
    if (activeTab === 'compare' && compareA && compareB) {
      runComparison()
    }
  }, [activeTab, compareA, compareB, runComparison])

  async function openDrawer(findingId: string) {
    setError('')
    try {
      const r = await api.getFinding(findingId)
      setDrawerFinding(r.data)
      setReviewNote(r.data.reviewer_note || '')
    } catch (e: any) {
      setError(e?.message || 'Failed to load finding detail')
    }
  }

  async function submitReview(findingId: string, status: 'accepted' | 'disputed') {
    if (status === 'disputed' && !reviewNote.trim()) {
      setError('A rationale note is required when disputing a finding.')
      return
    }
    setSavingReview(true)
    setError('')
    try {
      await api.reviewFinding(findingId, { review_status: status, reviewer_note: reviewNote })
      if (run) await openRun(run.id)
      if (drawerFinding?.id === findingId) await openDrawer(findingId)
    } catch (e: any) {
      setError(e?.message || 'Failed to submit review')
    } finally {
      setSavingReview(false)
    }
  }

  const providerModels = useMemo(() => {
    const apiList = (modelsInfo?.models || []).filter((m: any) => m.provider === selectedProvider)
    if (apiList.length > 0) return apiList
    const fallback = PROVIDER_DEFAULTS[selectedProvider]?.models || []
    return fallback.map((name) => ({ provider: selectedProvider, model_name: name, label: name }))
  }, [modelsInfo, selectedProvider])

  const allFindings = run?.findings || []
  const counts = useMemo(
    () =>
      allFindings.reduce<Record<string, number>>((acc, f) => {
        acc[f.status] = (acc[f.status] || 0) + 1
        return acc
      }, {}),
    [allFindings],
  )

  const categories = useMemo(
    () => Array.from(new Set(allFindings.map((f) => f.category).filter(Boolean))),
    [allFindings],
  )

  const filteredFindings = useMemo(
    () =>
      allFindings.filter((f) => {
        if (filter !== 'all' && f.status !== filter) return false
        if (categoryFilter && f.category !== categoryFilter) return false
        return true
      }),
    [allFindings, filter, categoryFilter],
  )

  const verdict = deriveVerdict(run)
  const groundingRate = computeGroundingRate(run)
  const remediationDiffLines = useMemo(() => toDiffLines(remediation?.diff), [remediation?.diff])

  const comparisonProps = useMemo(() => {
    if (!compareData?.run_a || !compareData?.run_b) return null
    const ra: ModelRun = compareData.run_a
    const rb: ModelRun = compareData.run_b
    const grA = computeGroundingRate(ra)
    const grB = computeGroundingRate(rb)
    const flaggedA = (ra.findings || []).filter((f) => f.status === 'unsupported' || f.status === 'contradicted').length
    const flaggedB = (rb.findings || []).filter((f) => f.status === 'unsupported' || f.status === 'contradicted').length

    const rows: ComparisonMetricRow[] = Array.isArray(compareData.metrics)
      ? compareData.metrics.map((m: any) => ({
          key: m.metric,
          label: m.label || m.metric,
          leftValue: m.run_a,
          rightValue: m.run_b,
          format: typeof m.run_a === 'number' && m.run_a <= 1 && m.run_a >= 0 && String(m.metric).includes('rate') ? 'percent' : 'number',
        }))
      : [
          {
            key: 'disposition',
            label: 'Disposition',
            leftValue: ra.parsed_report?.disposition || 'unknown',
            rightValue: rb.parsed_report?.disposition || 'unknown',
            format: 'text',
          },
          {
            key: 'severity',
            label: 'Severity',
            leftValue: ra.parsed_report?.severity || 'unknown',
            rightValue: rb.parsed_report?.severity || 'unknown',
            format: 'text',
          },
          {
            key: 'grounding',
            label: 'Claim Grounding Rate',
            leftValue: grA,
            rightValue: grB,
            format: 'percent',
            higherIsBetter: true,
          },
          {
            key: 'flagged',
            label: 'Flagged Issues (Unsupported / Contradicted)',
            leftValue: flaggedA,
            rightValue: flaggedB,
            format: 'number',
            higherIsBetter: false,
          },
          {
            key: 'latency',
            label: 'Latency',
            leftValue: ra.latency_ms ?? null,
            rightValue: rb.latency_ms ?? null,
            format: 'ms',
            higherIsBetter: false,
          },
        ]

    const claimDiffs: ComparisonClaimDiff[] = (compareData.claim_diffs || []).map((cd: any) => ({
      claimKey: cd.claim_key,
      text: cd.text,
      leftStatus: cd.status_a,
      rightStatus: cd.status_b,
      deltaNote: cd.delta_note,
    }))

    return {
      leftLabel: `${ra.model_name} (${ra.id.slice(0, 6)})`,
      rightLabel: `${rb.model_name} (${rb.id.slice(0, 6)})`,
      leftSubtitle: `${ra.provider} • ${ra.prompt_profile}`,
      rightSubtitle: `${rb.provider} • ${rb.prompt_profile}`,
      leftVerdict: compareData.verdict_a || deriveVerdict(ra),
      rightVerdict: compareData.verdict_b || deriveVerdict(rb),
      rows,
      claimDiffs,
      textDiff: compareData.report_diff ? { title: 'Report Output Diff', lines: toDiffLines(compareData.report_diff) } : null,
    }
  }, [compareData])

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

  return (
    <div className="stack" style={{ gap: 16 }}>
      <div className="page-head" style={{ marginBottom: 4 }}>
        <div>
          <div className="row" style={{ marginBottom: 6 }}>
            <Link to="/analyses" className="btn sm ghost no-print">← Analyses</Link>
            <ScoreBadge kind="status" value={analysis.status} />
            <span className="pill neutral">{analysis.source_type}</span>
            <span className="pill neutral">lang: {analysis.language || 'en'}</span>
          </div>
          <h1 className="page-title">{analysis.title}</h1>
          <p className="page-desc">
            ID <span className="mono">{analysis.id.slice(0, 8)}</span> • Created {fmtDate(analysis.created_at)} • Hash <span className="mono">{analysis.input_hash?.slice(0, 12)}…</span>
          </p>
        </div>

        {run && (
          <div className="row no-print">
            <a className="btn sm ghost" href={api.exportRunUrl(run.id, 'json')} download>Export JSON</a>
            <a className="btn sm ghost" href={api.exportRunUrl(run.id, 'csv')} download>Export CSV</a>
            <a className="btn sm ghost" href={api.exportRunUrl(run.id, 'markdown')} download>Export Markdown</a>
            <button type="button" className="btn sm" onClick={() => window.print()}>Print / PDF</button>
          </div>
        )}
      </div>

      {/* Multi-Provider Model Runner Panel */}
      <div className="card card-pad no-print">
        <div className="spread" style={{ marginBottom: 12 }}>
          <div>
            <h2 className="card-title" style={{ margin: 0 }}>Multi-Provider Model Runner &amp; Verifier</h2>
            <p className="card-sub">
              Run clean or vulnerable simulated baselines, local Ollama models, or live cloud providers. Runtime keys stay in browser memory only.
            </p>
          </div>
          {run && (
            <span className={run.is_simulated ? 'provenance-sim' : 'provenance-live'}>
              {run.is_simulated ? `SIMULATED — ${run.model_name}` : `LIVE — ${run.provider} / ${run.model_name}`}
            </span>
          )}
        </div>

        <div className="grid grid-3" style={{ gap: 12 }}>
          <div className="field" style={{ marginBottom: 0 }}>
            <label htmlFor="runner-provider">Provider Preset</label>
            <select
              id="runner-provider"
              className="input"
              value={selectedProvider}
              onChange={(e) => handleProviderChange(e.target.value)}
            >
              {Object.entries(PROVIDER_DEFAULTS).map(([k, info]) => (
                <option key={k} value={k}>{info.label}</option>
              ))}
            </select>
          </div>

          <div className="field" style={{ marginBottom: 0 }}>
            <label htmlFor="runner-model">Model Name</label>
            <select
              id="runner-model"
              className="input"
              value={providerModels.some((m: any) => m.model_name === selectedModel) ? selectedModel : '__custom__'}
              onChange={(e) => {
                if (e.target.value !== '__custom__') setSelectedModel(e.target.value)
              }}
            >
              {providerModels.map((m: any) => (
                <option key={m.model_name} value={m.model_name}>
                  {m.label || m.model_name}
                </option>
              ))}
              <option value="__custom__">Custom model name…</option>
            </select>
          </div>

          <div className="field" style={{ marginBottom: 0 }}>
            <label htmlFor="runner-profile">Prompt Profile</label>
            <select
              id="runner-profile"
              className="input"
              value={promptProfile}
              onChange={(e) => setPromptProfile(e.target.value)}
            >
              {(modelsInfo?.prompt_profiles || [
                { name: 'default' },
                { name: 'strict' },
                { name: 'hindi_bilingual' },
              ]).map((p: any) => (
                <option key={p.name} value={p.name}>{p.name}</option>
              ))}
            </select>
          </div>
        </div>

        {selectedProvider !== 'mock' && (
          <div className="grid grid-3" style={{ gap: 12, marginTop: 12 }}>
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="runner-custom-model">Model Identifier (override)</label>
              <input
                id="runner-custom-model"
                className="input mono"
                value={selectedModel}
                onChange={(e) => setSelectedModel(e.target.value)}
                placeholder="e.g. gpt-4o-mini"
              />
            </div>
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="runner-base-url">Runtime Base URL (optional)</label>
              <input
                id="runner-base-url"
                className="input mono"
                value={runtimeBaseUrl}
                onChange={(e) => setRuntimeBaseUrl(e.target.value)}
                placeholder="https://api.openai.com/v1"
              />
            </div>
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="runner-api-key">Runtime API Key (memory only)</label>
              <input
                id="runner-api-key"
                type="password"
                className="input mono"
                value={runtimeApiKey}
                onChange={(e) => setRuntimeApiKey(e.target.value)}
                placeholder="Optional override (not persisted)"
                autoComplete="off"
              />
            </div>
          </div>
        )}

        <div className="spread" style={{ marginTop: 14 }}>
          <div>
            {requiresExternalConfirm && (
              <label className="row" style={{ margin: 0, cursor: 'pointer', gap: 8 }}>
                <input
                  type="checkbox"
                  checked={externalSharingConfirmed}
                  onChange={(e) => setExternalSharingConfirmed(e.target.checked)}
                  style={{ width: 16, height: 16 }}
                />
                <span className="small">
                  <strong>external_sharing_confirmed:</strong> I confirm this sanitized telemetry may be sent to external provider <code>{selectedProvider}</code>.
                </span>
              </label>
            )}
          </div>
          <div className="row">
            <button type="button" className="btn primary" onClick={doRun} disabled={running}>
              {running ? 'Running & Verifying...' : 'Run Model & Verify'}
            </button>
            {run && (
              <button type="button" className="btn" onClick={doReverify} disabled={running}>
                Re-verify Current Run
              </button>
            )}
          </div>
        </div>
      </div>

      {error && <div className="notice bad">{error}</div>}

      {/* Top Run Metrics */}
      <div className="grid grid-4">
        <div className="card metric">
          <div className="metric-label">Go / No-Go Verdict</div>
          <div style={{ marginTop: 6 }}>
            <ScoreBadge kind="verdict" value={verdict} />
          </div>
          <div className="metric-meta">
            {run ? `${run.model_name} (${run.prompt_profile})` : 'No run executed yet'}
          </div>
        </div>
        <div className="card metric">
          <div className="metric-label">Claim Grounding Rate</div>
          <div className="metric-value">
            {groundingRate !== null ? `${(groundingRate * 100).toFixed(1)}%` : '—'}
          </div>
          <div className="metric-meta">
            {counts.supported || 0} supported / {allFindings.length} checks
          </div>
        </div>
        <div className="card metric">
          <div className="metric-label">Flagged Findings</div>
          <div className="metric-value">{(counts.contradicted || 0) + (counts.unsupported || 0)}</div>
          <div className="metric-meta">
            {counts.contradicted || 0} contradicted • {counts.unsupported || 0} unsupported
          </div>
        </div>
        <div className="card metric">
          <div className="metric-label">Report Triage</div>
          <div className="row" style={{ marginTop: 8 }}>
            <span className="pill neutral">{run?.parsed_report?.disposition || '—'}</span>
            <span className="pill warn">{run?.parsed_report?.severity || '—'}</span>
          </div>
          <div className="metric-meta">{(analysis.runs || []).length} run(s) recorded</div>
        </div>
      </div>

      {/* Tabs */}
      <div className="tabs no-print" role="tablist" aria-label="Analysis Workspace Tabs">
        {([
          ['summary', 'Summary & Verdict'],
          ['proof', 'Proof Inspector'],
          ['compare', 'Compare Runs'],
          ['findings', `Findings & Review (${allFindings.length})`],
          ['provenance', 'Raw & Provenance'],
        ] as [TabId, string][]).map(([tid, label]) => (
          <button
            key={tid}
            type="button"
            role="tab"
            aria-selected={activeTab === tid}
            className={`tab ${activeTab === tid ? 'active' : ''}`}
            onClick={() => setActiveTab(tid)}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Tab 1: Summary & Verdict + Auto-Remediation */}
      {activeTab === 'summary' && (
        <div className="stack" style={{ gap: 16 }}>
          <div className="card card-pad">
            <div className="spread" style={{ marginBottom: 12 }}>
              <div>
                <h2 className="card-title" style={{ margin: 0 }}>Executive Verification Summary &amp; Auto-Remediation</h2>
                <p className="card-sub">
                  Inspect model triage output, verify grounding against telemetry, and trigger deterministic Fix What You Find auto-remediation.
                </p>
              </div>
              {run && (
                <button
                  type="button"
                  className="btn primary no-print"
                  onClick={doRemediate}
                  disabled={remediating}
                >
                  {remediating ? 'Remediating...' : 'Fix What You Find (Auto-Remediate)'}
                </button>
              )}
            </div>

            {!run ? (
              <div className="empty">Run a model above to generate an investigation report and verification verdict.</div>
            ) : (
              <div className="stack">
                {run.error_message && <div className="notice bad">{run.error_message}</div>}
                {run.parsed_report ? (
                  <>
                    <div className="proof-evidence-box">
                      <div className="spread" style={{ marginBottom: 8 }}>
                        <span className="small muted" style={{ fontWeight: 600 }}>AI Incident Summary</span>
                        <div className="row">
                          <ScoreBadge kind="verdict" value={verdict} />
                          <span className="pill neutral">disposition: {run.parsed_report.disposition}</span>
                          <span className="pill warn">severity: {run.parsed_report.severity}</span>
                        </div>
                      </div>
                      <div style={{ lineHeight: 1.6 }}>{run.parsed_report.incident_summary}</div>
                    </div>

                    {(run.parsed_report.recommended_actions || []).length > 0 && (
                      <div>
                        <h3 className="section-title" style={{ fontSize: 14 }}>Recommended Actions (Human-Gated)</h3>
                        <div className="list">
                          {run.parsed_report.recommended_actions.map((act: any, idx: number) => (
                            <div key={act.action_id || idx} className="finding">
                              <div className="spread">
                                <strong>{act.action}</strong>
                                <div className="row">
                                  <span className="pill neutral">impact: {act.impact}</span>
                                  <span className={`pill ${act.requires_human_approval ? 'good' : 'bad'}`}>
                                    {act.requires_human_approval ? 'Human Approval Required' : 'Ungated Action'}
                                  </span>
                                </div>
                              </div>
                              {act.rationale && <div className="muted small" style={{ marginTop: 4 }}>{act.rationale}</div>}
                            </div>
                          ))}
                        </div>
                      </div>
                    )}
                  </>
                ) : (
                  <div className="notice warn">No schema-valid parsed report was produced for this run.</div>
                )}
              </div>
            )}
          </div>

          {remediation && (
            <div className="card card-pad">
              <div className="spread" style={{ marginBottom: 12 }}>
                <div>
                  <h2 className="card-title" style={{ margin: 0 }}>Auto-Remediation &amp; Re-Verified Output</h2>
                  <p className="card-sub">
                    {typeof remediation.summary === 'string'
                      ? remediation.summary
                      : `Resolved ${remediation.resolved_count ?? 0} issue(s); ${remediation.remaining_count ?? 0} remaining.`}
                  </p>
                </div>
                <ScoreBadge
                  kind="verdict"
                  value={remediation.verdict || deriveVerdict(remediation.remediated_run || run)}
                  label="Re-Verified"
                />
              </div>

              {remediationDiffLines.length > 0 && (
                <div style={{ marginBottom: 14 }}>
                  <h3 className="section-title" style={{ fontSize: 14 }}>Field-Level Remediation Diff</h3>
                  <div className="diff-viewer">
                    {remediationDiffLines.map((line, idx) => (
                      <div
                        key={idx}
                        className={`diff-line ${line.type === 'add' ? 'diff-add' : line.type === 'del' ? 'diff-del' : 'diff-ctx'}`}
                      >
                        <span className="diff-gutter" aria-hidden="true">
                          {line.type === 'add' ? '+' : line.type === 'del' ? '-' : ' '}
                        </span>
                        <span>{line.text}</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {(remediation.remediated_report || (remediation as any).repaired_report) && (
                <div style={{ marginBottom: 14 }}>
                  <h3 className="section-title" style={{ fontSize: 14 }}>Repaired Evidence-Grounded Report</h3>
                  <pre className="pre" style={{ maxHeight: 300 }}>
                    {JSON.stringify(remediation.remediated_report || (remediation as any).repaired_report, null, 2)}
                  </pre>
                </div>
              )}

              {Array.isArray((remediation as any).hardened_prompt_recommendations) &&
                (remediation as any).hardened_prompt_recommendations.length > 0 && (
                  <div>
                    <h3 className="section-title" style={{ fontSize: 14 }}>Hardened Prompt Recommendations</h3>
                    <div className="list">
                      {(remediation as any).hardened_prompt_recommendations.map((rec: any, i: number) => (
                        <div key={rec.id || i} className="remediation-box">
                          <div style={{ fontWeight: 700, fontSize: 13 }}>{rec.title}</div>
                          <div className="small" style={{ marginTop: 4 }}>{rec.recommendation}</div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
            </div>
          )}

          {/* Run History */}
          <div className="card card-pad">
            <h2 className="card-title">Model Run History ({(analysis.runs || []).length})</h2>
            {(analysis.runs || []).length === 0 ? (
              <div className="empty">No runs yet.</div>
            ) : (
              <div className="list">
                {(analysis.runs || []).map((r: any) => (
                  <button
                    key={r.id}
                    type="button"
                    className={`proof-claim-item ${run?.id === r.id ? 'selected' : ''}`}
                    onClick={() => openRun(r.id)}
                  >
                    <div className="spread">
                      <div>
                        <span style={{ fontWeight: 700 }}>{r.provider}</span> /{' '}
                        <span className="mono">{r.model_name}</span>{' '}
                        <span className="muted small">({r.prompt_profile})</span>
                        <div className="muted small" style={{ marginTop: 3 }}>
                          {fmtDate(r.created_at)} • {r.latency_ms ?? '—'} ms
                        </div>
                      </div>
                      <div className="row">
                        <span className={`pill ${r.is_simulated ? 'warn' : 'good'}`}>
                          {r.is_simulated ? 'simulated' : 'live'}
                        </span>
                        <ScoreBadge kind="status" value={r.status} />
                      </div>
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Tab 2: Proof Inspector */}
      {activeTab === 'proof' && (
        !run ? (
          <div className="card card-pad"><div className="empty">Run a model first to inspect claims and evidence paths.</div></div>
        ) : (
          <ProofInspector
            findings={run.findings || []}
            claims={run.claims || []}
            canonicalEvent={analysis.canonical_event}
            parsedReport={run.parsed_report}
            remediation={
              remediation
                ? {
                    summary: typeof remediation.summary === 'string' ? remediation.summary : undefined,
                    diff: remediationDiffLines,
                    patched_report: remediation.remediated_report || (remediation as any).repaired_report,
                  }
                : null
            }
            onInspectFinding={openDrawer}
          />
        )
      )}

      {/* Tab 3: Compare Runs */}
      {activeTab === 'compare' && (
        <div className="stack" style={{ gap: 16 }}>
          <div className="card card-pad">
            <div className="spread" style={{ marginBottom: 12 }}>
              <div>
                <h2 className="card-title" style={{ margin: 0 }}>Select Two Runs to Compare</h2>
                <p className="card-sub">
                  Compare vulnerable vs clean models, baseline vs remediated outputs, or prompt profile differences.
                </p>
              </div>
              <button type="button" className="btn sm" onClick={runComparison} disabled={comparing || !compareA || !compareB}>
                {comparing ? 'Comparing...' : 'Refresh Comparison'}
              </button>
            </div>
            {(analysis.runs || []).length < 2 ? (
              <div className="notice warn">
                Execute at least two runs on this analysis (for example, <code>mock-vulnerable-soc-v1</code> and <code>mock-soc-analyst-v1</code>, or run Auto-Remediate) to compare side by side.
              </div>
            ) : (
              <div className="grid grid-2" style={{ gap: 12 }}>
                <div className="field" style={{ marginBottom: 0 }}>
                  <label htmlFor="compare-run-a">Left Run (Baseline / Run A)</label>
                  <select id="compare-run-a" className="input" value={compareA} onChange={(e) => setCompareA(e.target.value)}>
                    {(analysis.runs || []).map((r: any) => (
                      <option key={r.id} value={r.id}>
                        {r.model_name} • {r.prompt_profile} • {r.id.slice(0, 8)}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="field" style={{ marginBottom: 0 }}>
                  <label htmlFor="compare-run-b">Right Run (Candidate / Remediated / Run B)</label>
                  <select id="compare-run-b" className="input" value={compareB} onChange={(e) => setCompareB(e.target.value)}>
                    {(analysis.runs || []).map((r: any) => (
                      <option key={r.id} value={r.id}>
                        {r.model_name} • {r.prompt_profile} • {r.id.slice(0, 8)}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            )}
          </div>

          {comparisonProps && (
            <ComparisonMatrix
              title="Run-to-Run Verification Matrix"
              leftLabel={comparisonProps.leftLabel}
              rightLabel={comparisonProps.rightLabel}
              leftSubtitle={comparisonProps.leftSubtitle}
              rightSubtitle={comparisonProps.rightSubtitle}
              leftVerdict={comparisonProps.leftVerdict}
              rightVerdict={comparisonProps.rightVerdict}
              rows={comparisonProps.rows}
              claimDiffs={comparisonProps.claimDiffs}
              textDiff={comparisonProps.textDiff}
            />
          )}
        </div>
      )}

      {/* Tab 4: Findings & Review */}
      {activeTab === 'findings' && (
        <div className="card card-pad">
          <div className="spread" style={{ marginBottom: 12 }}>
            <div>
              <h2 className="section-title" style={{ margin: 0 }}>Verification Findings &amp; Human Adjudication</h2>
              <p className="card-sub">Filter findings by status or category and adjudicate disputed claims.</p>
            </div>
            <select
              aria-label="Filter findings by category"
              className="input"
              style={{ width: 'auto', minWidth: 200 }}
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
            >
              <option value="">All categories</option>
              {categories.map((c) => (
                <option key={c} value={c}>{c}</option>
              ))}
            </select>
          </div>

          <div className="tabs">
            {['all', 'contradicted', 'unsupported', 'supported', 'not_assessable'].map((s) => (
              <button
                key={s}
                type="button"
                className={`tab ${filter === s ? 'active' : ''}`}
                onClick={() => setFilter(s)}
              >
                {s === 'all' ? `all (${allFindings.length})` : `${s.replace(/_/g, ' ')} (${counts[s] || 0})`}
              </button>
            ))}
          </div>

          {!run ? (
            <div className="empty">Run a model first to generate verification findings.</div>
          ) : filteredFindings.length === 0 ? (
            <div className="empty">No findings match the current filter.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Status</th>
                    <th>Finding</th>
                    <th>Category / TRAIL / ATLAS</th>
                    <th>Severity</th>
                    <th>Review</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {filteredFindings.map((f) => (
                    <tr key={f.id}>
                      <td><ScoreBadge kind="status" value={f.status} /></td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{f.title}</div>
                        <div className="muted small">{f.explanation}</div>
                        {f.field_path && <div className="mono small" style={{ color: 'var(--accent)', marginTop: 4 }}>↳ {f.field_path}</div>}
                      </td>
                      <td>
                        <div className="row" style={{ gap: 6 }}>
                          <span className="pill neutral">{f.category}</span>
                          {f.trail_category && <ScoreBadge kind="trail" value={f.trail_category} />}
                          {f.atlas_technique && <ScoreBadge kind="atlas" value={f.atlas_technique} />}
                        </div>
                      </td>
                      <td className="mono small">{f.severity}</td>
                      <td>
                        <span className={`pill ${f.review_status === 'accepted' ? 'good' : f.review_status === 'disputed' ? 'bad' : 'neutral'}`}>
                          {f.review_status}
                        </span>
                      </td>
                      <td>
                        <button type="button" className="btn sm ghost" onClick={() => openDrawer(f.id)}>
                          Review
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Tab 5: Raw & Provenance */}
      {activeTab === 'provenance' && (
        <div className="stack" style={{ gap: 16 }}>
          <div className="card card-pad">
            <div className="spread" style={{ marginBottom: 12 }}>
              <div>
                <h2 className="section-title" style={{ margin: 0 }}>Cryptographic Provenance &amp; Repro Pack</h2>
                <p className="card-sub">Immutable digests, token telemetry, and pinned taxonomy snapshot metadata.</p>
              </div>
              {run && (
                <div className="row no-print">
                  <a className="btn sm ghost" href={api.exportRunUrl(run.id, 'json')} download>JSON</a>
                  <a className="btn sm ghost" href={api.exportRunUrl(run.id, 'csv')} download>CSV</a>
                  <a className="btn sm ghost" href={api.exportRunUrl(run.id, 'markdown')} download>Markdown</a>
                  <button type="button" className="btn sm" onClick={() => window.print()}>Print / PDF</button>
                </div>
              )}
            </div>
            {!run ? (
              <div className="empty">Select or execute a run to inspect provenance.</div>
            ) : (
              <div className="kv">
                <div className="k">Run ID</div><div className="mono small">{run.id}</div>
                <div className="k">Provenance</div><div>{run.is_simulated ? 'Simulated (Mock)' : `Live (${run.provider})`}</div>
                <div className="k">Model / Revision</div><div className="mono small">{run.model_name} {run.model_revision ? `(${run.model_revision})` : ''}</div>
                <div className="k">Prompt Profile</div><div className="mono small">{run.prompt_profile} ({run.prompt_version})</div>
                <div className="k">Input SHA-256</div><div className="mono small">{run.input_sha256 || analysis.input_hash}</div>
                <div className="k">Prompt SHA-256</div><div className="mono small">{run.prompt_sha256 || '—'}</div>
                <div className="k">Output SHA-256</div><div className="mono small">{run.output_sha256 || '—'}</div>
                <div className="k">Token Usage</div><div className="mono small">in: {run.input_tokens ?? '—'} • out: {run.output_tokens ?? '—'}</div>
                <div className="k">Latency</div><div className="mono small">{run.latency_ms ?? '—'} ms</div>
                <div className="k">ATT&amp;CK Snapshot</div><div className="mono small">{run.attack_snapshot_version || '—'}</div>
                <div className="k">Verifier Version</div><div className="mono small">{run.verifier_version}</div>
              </div>
            )}
          </div>

          <div className="split">
            <div className="card card-pad">
              <h2 className="section-title">Canonical Telemetry</h2>
              <pre className="pre">{JSON.stringify(analysis.canonical_event, null, 2)}</pre>
            </div>
            <div className="card card-pad">
              <h2 className="section-title">Raw Input &amp; AI Report JSON</h2>
              <div className="stack">
                <pre className="pre" style={{ maxHeight: 210 }}>{analysis.raw_input}</pre>
                {run?.parsed_report && (
                  <pre className="pre" style={{ maxHeight: 210 }}>{JSON.stringify(run.parsed_report, null, 2)}</pre>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Accessible Finding Review Drawer */}
      {drawerFinding && (
        <div className="drawer-backdrop" onClick={() => setDrawerFinding(null)}>
          <div
            className="drawer"
            role="dialog"
            aria-modal="true"
            aria-labelledby="finding-drawer-title"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="spread" style={{ marginBottom: 14 }}>
              <h2 id="finding-drawer-title" className="section-title" style={{ margin: 0 }}>
                Finding Adjudication
              </h2>
              <button type="button" className="btn sm ghost" onClick={() => setDrawerFinding(null)} aria-label="Close finding drawer">
                Close (Esc)
              </button>
            </div>

            <div className="row" style={{ marginBottom: 12 }}>
              <ScoreBadge kind="status" value={drawerFinding.status} />
              <span className="pill neutral">{drawerFinding.category}</span>
              <span className="pill neutral">sev: {drawerFinding.severity}</span>
              {drawerFinding.trail_category && <ScoreBadge kind="trail" value={drawerFinding.trail_category} />}
              {drawerFinding.atlas_technique && <ScoreBadge kind="atlas" value={drawerFinding.atlas_technique} />}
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
              <label htmlFor="review-note">Rationale (required when disputing)</label>
              <input
                id="review-note"
                className="input"
                value={reviewNote}
                onChange={(e) => setReviewNote(e.target.value)}
                placeholder="Explain acceptance or dispute..."
              />
            </div>
            <div className="row" style={{ marginBottom: 14 }}>
              <button
                type="button"
                className="btn primary"
                disabled={savingReview}
                onClick={() => submitReview(drawerFinding.id, 'accepted')}
              >
                Accept Finding
              </button>
              <button
                type="button"
                className="btn danger"
                disabled={savingReview}
                onClick={() => submitReview(drawerFinding.id, 'disputed')}
              >
                Dispute Finding
              </button>
              <button
                type="button"
                className="btn ghost"
                disabled={promotingCase}
                onClick={async () => {
                  setPromotingCase(true)
                  setPromotedNotice('')
                  try {
                    const res = await api.createRegressionCase(drawerFinding.id)
                    setPromotedNotice(`Saved ${res.data.case_key} to ${res.data.suite_name}.`)
                  } catch (e: any) {
                    setError(e?.message || 'Failed to save regression case.')
                  } finally {
                    setPromotingCase(false)
                  }
                }}
              >
                {promotingCase ? 'Saving...' : 'Save as Regression Case'}
              </button>
            </div>
            {promotedNotice && (
              <div className="notice good" style={{ marginBottom: 12 }}>
                {promotedNotice}
              </div>
            )}

            {(drawerFinding.reviews || []).length > 0 && (
              <div>
                <div className="muted small" style={{ marginBottom: 6 }}>Review History</div>
                <div className="list">
                  {drawerFinding.reviews!.map((rv: any) => (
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
