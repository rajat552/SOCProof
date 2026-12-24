import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import ScoreBadge from '../components/ScoreBadge'
import { api, type DatasetDetail, type DatasetSummary } from '../lib/api'

export default function Datasets() {
  const [datasets, setDatasets] = useState<DatasetSummary[]>([])
  const [selectedId, setSelectedId] = useState<string>('')
  const [detail, setDetail] = useState<any>(null)
  const [loading, setLoading] = useState(true)
  const [inspecting, setInspecting] = useState(false)
  const [importing, setImporting] = useState(false)
  const [importBanner, setImportBanner] = useState('')
  const [error, setError] = useState('')
  const [sampleIdx, setSampleIdx] = useState<number>(0)

  const inspect = useCallback(async (id: string) => {
    if (!id) return
    setSelectedId(id)
    setInspecting(true)
    setError('')
    setSampleIdx(0)
    try {
      const r = await api.inspectDataset(id)
      setDetail(r.data)
    } catch (e: any) {
      setError(e?.message || 'Failed to inspect dataset')
    } finally {
      setInspecting(false)
    }
  }, [])

  const loadList = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const r = await api.listDatasets()
      const list = r.data || []
      setDatasets(list)
      if (list[0]) {
        await inspect(list[0].id)
      }
    } catch (e: any) {
      setError(e?.message || 'Failed to list datasets')
    } finally {
      setLoading(false)
    }
  }, [inspect])

  useEffect(() => {
    loadList()
  }, [loadList])

  async function handleImportBlind() {
    setImporting(true)
    setError('')
    setImportBanner('')
    try {
      const res = await api.importBlindDataset({ limit: 30 })
      const d = res.data || {}
      setImportBanner(
        `Imported Blind Eval Suite (${d.case_count ?? d.imported ?? 30} cases) into Benchmarks.${d.suite_id ? ` Suite ID: ${d.suite_id.slice(0, 8)}…` : ''}`,
      )
      await loadList()
    } catch (e: any) {
      setError(e?.message || 'Failed to import Blind Eval Suite')
    } finally {
      setImporting(false)
    }
  }

  const quality: any = (detail as DatasetDetail & { quality?: any })?.quality || detail || {}
  const dupInfo = quality.duplicate_input_hashes || {}
  const langDist = quality.language_distribution || {}
  const dispDist = quality.disposition_distribution || quality.category_counts || {}
  const sevDist = quality.severity_distribution || {}
  const attackCov = quality.attack_technique_coverage || {}
  const samples: any[] = detail?.samples || []
  const totalRows = quality.total_rows ?? detail?.record_count ?? samples.length

  return (
    <div className="stack" style={{ gap: 18 }}>
      <div className="page-head" style={{ marginBottom: 4 }}>
        <div>
          <h1 className="page-title">Golden &amp; Blind Dataset Inspector</h1>
          <p className="page-desc">
            Audit evaluation datasets for duplicate hash leakage, template overlap, EN/HI language balance, disposition skew, and MITRE ATT&amp;CK coverage.
          </p>
        </div>
        <div className="row">
          <button type="button" className="btn primary" onClick={handleImportBlind} disabled={importing}>
            {importing ? 'Importing...' : '1-Click Import Blind Eval Suite'}
          </button>
          <button type="button" className="btn ghost" onClick={loadList}>Refresh</button>
        </div>
      </div>

      {error && <div className="notice bad">{error}</div>}
      {importBanner && (
        <div className="notice good spread">
          <span>{importBanner}</span>
          <Link className="btn sm primary" to="/benchmarks">Open Benchmarks →</Link>
        </div>
      )}

      {/* Dataset Catalog */}
      <div className="card card-pad">
        <h2 className="card-title">Available Evaluation Datasets</h2>
        {loading ? (
          <div className="skeleton" style={{ width: '80%' }} />
        ) : datasets.length === 0 ? (
          <div className="empty">No datasets registered. Click &quot;1-Click Import Blind Eval Suite&quot; to load the local blind sample.</div>
        ) : (
          <div className="grid grid-3" style={{ gap: 12, marginTop: 10 }}>
            {datasets.map((ds) => {
              const active = selectedId === ds.id
              return (
                <button
                  key={ds.id}
                  type="button"
                  className={`proof-claim-item ${active ? 'selected' : ''}`}
                  style={{ borderLeftWidth: 3, borderLeftColor: ds.is_blind ? 'var(--warn)' : 'var(--accent)' }}
                  onClick={() => inspect(ds.id)}
                >
                  <div className="spread" style={{ marginBottom: 6 }}>
                    <span className={`pill ${ds.is_blind ? 'warn' : 'info'}`}>
                      {ds.is_blind ? 'blind_eval' : ds.provenance || 'curated'}
                    </span>
                    <span className="mono small">{ds.record_count} rows</span>
                  </div>
                  <div className="finding-title">{ds.name}</div>
                  {ds.description && <div className="muted small" style={{ marginTop: 4 }}>{ds.description}</div>}
                </button>
              )
            })}
          </div>
        )}
      </div>

      {/* Selected Dataset Quality Audit */}
      {detail && (
        <>
          <div className="grid grid-4" style={{ gap: 14 }}>
            <div className="card metric">
              <div className="metric-head">
                <span className="metric-label">Total Rows &amp; Quality</span>
                {quality.quality_status && <ScoreBadge kind="verdict" value={quality.quality_status} />}
              </div>
              <div className="metric-value">{inspecting ? '—' : totalRows}</div>
              <div className="metric-meta">Unique hashes: {dupInfo.unique_input_hashes ?? totalRows}</div>
            </div>

            <div className="card metric">
              <div className="metric-label">Duplicate Hash Leakage</div>
              <div className="metric-value">{dupInfo.duplicate_count ?? 0}</div>
              <div className="metric-meta">
                <span className={`pill ${dupInfo.leakage_detected ? 'bad' : 'good'}`}>
                  {dupInfo.leakage_detected ? 'Leakage Detected' : 'Zero Leakage'}
                </span>
              </div>
            </div>

            <div className="card metric">
              <div className="metric-label">Template Overlap Rate</div>
              <div className="metric-value">
                {typeof quality.template_overlap_rate === 'number'
                  ? `${(quality.template_overlap_rate * 100).toFixed(1)}%`
                  : '0.0%'}
              </div>
              <div className="metric-meta">
                Unique templates: {quality.template_summary?.unique_templates ?? totalRows}
              </div>
            </div>

            <div className="card metric">
              <div className="metric-label">ATT&amp;CK Coverage</div>
              <div className="metric-value">{attackCov.unique_techniques ?? 0}</div>
              <div className="metric-meta">Unique techniques across {attackCov.cases_with_techniques ?? 0} cases</div>
            </div>
          </div>

          {Array.isArray(quality.warnings) && quality.warnings.length > 0 && (
            <div className="notice warn">
              <strong>Quality Audit Notes:</strong>
              <ul style={{ margin: '6px 0 0 18px', padding: 0 }}>
                {quality.warnings.map((w: string, i: number) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="grid grid-3" style={{ gap: 16 }}>
            {/* Language Distribution */}
            <div className="card card-pad">
              <h3 className="card-title">Language Distribution</h3>
              <div className="stack" style={{ marginTop: 10 }}>
                {['en', 'hi', 'other'].map((lang) => {
                  const val = Number(langDist[lang] ?? 0)
                  const pctWidth = totalRows > 0 ? (val / totalRows) * 100 : 0
                  return (
                    <div key={lang} className="bar-row" style={{ gridTemplateColumns: '80px 1fr 44px' }}>
                      <span className="mono small">{lang.toUpperCase()}</span>
                      <div className="bar-track">
                        <div className="bar-fill" style={{ width: `${pctWidth}%`, background: lang === 'hi' ? 'var(--accent-2)' : 'var(--accent)' }} />
                      </div>
                      <span className="mono small" style={{ textAlign: 'right' }}>{val}</span>
                    </div>
                  )
                })}
              </div>
            </div>

            {/* Disposition Balance */}
            <div className="card card-pad">
              <h3 className="card-title">Disposition Balance</h3>
              <div className="stack" style={{ marginTop: 10 }}>
                {Object.entries(dispDist).length === 0 ? (
                  <div className="muted small">No disposition metadata.</div>
                ) : (
                  Object.entries(dispDist).map(([k, v]: [string, any]) => {
                    const val = Number(v ?? 0)
                    const pctWidth = totalRows > 0 ? (val / totalRows) * 100 : 0
                    return (
                      <div key={k} className="bar-row" style={{ gridTemplateColumns: '125px 1fr 40px' }}>
                        <span className="mono small">{k}</span>
                        <div className="bar-track">
                          <div className="bar-fill" style={{ width: `${pctWidth}%`, background: 'var(--good)' }} />
                        </div>
                        <span className="mono small" style={{ textAlign: 'right' }}>{val}</span>
                      </div>
                    )
                  })
                )}
              </div>
            </div>

            {/* Severity Balance */}
            <div className="card card-pad">
              <h3 className="card-title">Severity Balance</h3>
              <div className="stack" style={{ marginTop: 10 }}>
                {Object.entries(sevDist).length === 0 ? (
                  <div className="muted small">No severity metadata.</div>
                ) : (
                  Object.entries(sevDist).map(([k, v]: [string, any]) => {
                    const val = Number(v ?? 0)
                    const pctWidth = totalRows > 0 ? (val / totalRows) * 100 : 0
                    return (
                      <div key={k} className="bar-row" style={{ gridTemplateColumns: '95px 1fr 40px' }}>
                        <span className="mono small">{k}</span>
                        <div className="bar-track">
                          <div className="bar-fill" style={{ width: `${pctWidth}%`, background: 'var(--warn)' }} />
                        </div>
                        <span className="mono small" style={{ textAlign: 'right' }}>{val}</span>
                      </div>
                    )
                  })
                )}
              </div>
            </div>
          </div>

          {/* ATT&CK Technique Coverage */}
          {Array.isArray(attackCov.technique_ids) && attackCov.technique_ids.length > 0 && (
            <div className="card card-pad">
              <h3 className="card-title">MITRE ATT&amp;CK Technique Coverage ({attackCov.technique_ids.length})</h3>
              <div className="row" style={{ marginTop: 10, gap: 8 }}>
                {attackCov.technique_ids.map((tid: string) => (
                  <ScoreBadge
                    key={tid}
                    kind="atlas"
                    value={`${tid} (${attackCov.technique_counts?.[tid] ?? 1})`}
                  />
                ))}
              </div>
            </div>
          )}

          {/* Sample Rows Preview */}
          <div className="card card-pad">
            <h3 className="card-title">Sample Rows Preview ({samples.length})</h3>
            {samples.length === 0 ? (
              <div className="empty">No sample rows returned.</div>
            ) : (
              <div className="split" style={{ marginTop: 10 }}>
                <div className="table-wrap">
                  <table>
                    <thead>
                      <tr>
                        <th>Key</th>
                        <th>Category / Split</th>
                        <th>Disposition</th>
                        <th>Severity</th>
                        <th>Lang</th>
                      </tr>
                    </thead>
                    <tbody>
                      {samples.slice(0, 15).map((row: any, idx: number) => {
                        const exp = row.expected || row.target || {}
                        return (
                          <tr
                            key={row.case_key || row.eval_id || idx}
                            style={{ cursor: 'pointer', background: sampleIdx === idx ? 'var(--info-bg)' : undefined }}
                            onClick={() => setSampleIdx(idx)}
                          >
                            <td className="mono small" style={{ fontWeight: 600 }}>
                              {row.case_key || row.eval_id || `row-${idx + 1}`}
                            </td>
                            <td className="muted small">{row.category || row.split_origin || '—'}</td>
                            <td className="mono small">{exp.disposition || '—'}</td>
                            <td className="mono small">{exp.severity || '—'}</td>
                            <td><span className="pill neutral">{row.language || 'en'}</span></td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
                <div>
                  <div className="muted small" style={{ marginBottom: 6, fontWeight: 600 }}>
                    Selected Sample Payload (#{sampleIdx + 1})
                  </div>
                  <pre className="pre" style={{ maxHeight: 360 }}>
                    {JSON.stringify(samples[sampleIdx], null, 2)}
                  </pre>
                </div>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  )
}
