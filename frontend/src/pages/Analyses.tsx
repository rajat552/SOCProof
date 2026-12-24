import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import ScoreBadge from '../components/ScoreBadge'
import { api, fmtDate, type Analysis } from '../lib/api'

export default function Analyses() {
  const [items, setItems] = useState<Analysis[]>([])
  const [statusFilter, setStatusFilter] = useState('')
  const [sourceFilter, setSourceFilter] = useState('')
  const [query, setQuery] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  const [deleteTarget, setDeleteTarget] = useState<Analysis | null>(null)
  const [deleting, setDeleting] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const r = await api.listAnalyses({
        status: statusFilter || undefined,
        source_type: sourceFilter || undefined,
      })
      setItems(r.data || [])
    } catch (e: any) {
      setError(e?.message || 'Failed to load analyses')
    } finally {
      setLoading(false)
    }
  }, [statusFilter, sourceFilter])

  useEffect(() => {
    load()
  }, [load])

  useEffect(() => {
    if (!deleteTarget) return
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape' && !deleting) setDeleteTarget(null)
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [deleteTarget, deleting])

  const filtered = items.filter((a) => {
    const q = query.trim().toLowerCase()
    if (!q) return true
    const hay = [a.title, a.status, a.source_type, a.language, a.notes, a.input_hash]
      .filter(Boolean)
      .join(' ')
      .toLowerCase()
    return hay.includes(q)
  })

  async function confirmDelete() {
    if (!deleteTarget) return
    setDeleting(true)
    setError('')
    try {
      await api.deleteAnalysis(deleteTarget.id)
      setItems((prev) => prev.filter((i) => i.id !== deleteTarget.id))
      setDeleteTarget(null)
    } catch (e: any) {
      setError(e?.message || 'Failed to delete analysis')
    } finally {
      setDeleting(false)
    }
  }

  function resetFilters() {
    setStatusFilter('')
    setSourceFilter('')
    setQuery('')
  }

  const hasFilters = Boolean(statusFilter || sourceFilter || query.trim())

  return (
    <div className="stack" style={{ gap: 16 }}>
      <div className="page-head" style={{ marginBottom: 4 }}>
        <div>
          <h1 className="page-title">Analyses</h1>
          <p className="page-desc">
            Saved security alerts and telemetry events. Open any analysis to run models, inspect claim-by-claim proof, compare runs, or auto-remediate findings.
          </p>
        </div>
        <Link className="btn primary" to="/analyses/new">New Analysis</Link>
      </div>

      <div className="card card-pad">
        <div className="spread" style={{ marginBottom: 14, gap: 12 }}>
          <div className="row" style={{ flex: 1, minWidth: 280 }}>
            <input
              type="search"
              className="input"
              aria-label="Search analyses"
              style={{ maxWidth: 320 }}
              placeholder="Search title, notes, hash, or language..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <select
              aria-label="Filter by status"
              className="input"
              style={{ width: 'auto', minWidth: 150 }}
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="">All statuses</option>
              <option value="ready">Ready</option>
              <option value="completed">Completed</option>
              <option value="failed">Failed</option>
            </select>
            <select
              aria-label="Filter by source type"
              className="input"
              style={{ width: 'auto', minWidth: 150 }}
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
            >
              <option value="">All sources</option>
              <option value="json">JSON</option>
              <option value="jsonl">JSONL</option>
              <option value="csv">CSV</option>
              <option value="manual">Manual / Syslog</option>
            </select>
            {hasFilters && (
              <button type="button" className="btn sm ghost" onClick={resetFilters}>
                Reset
              </button>
            )}
          </div>
          <button type="button" className="btn ghost" onClick={load}>Refresh</button>
        </div>

        {error && <div className="notice bad" style={{ marginBottom: 12 }}>{error}</div>}

        {loading ? (
          <div className="stack">
            <div className="skeleton" style={{ width: '85%' }} />
            <div className="skeleton" style={{ width: '70%' }} />
            <div className="skeleton" style={{ width: '78%' }} />
          </div>
        ) : filtered.length === 0 ? (
          <div className="empty">
            {hasFilters ? (
              <div className="stack" style={{ alignItems: 'center' }}>
                <div>No analyses match the selected filters.</div>
                <button type="button" className="btn sm" onClick={resetFilters}>Clear Filters</button>
              </div>
            ) : (
              <div className="stack" style={{ alignItems: 'center' }}>
                <div>No analyses saved yet. Create one from a SOC preset or upload telemetry.</div>
                <Link className="btn sm primary" to="/analyses/new">New Analysis</Link>
              </div>
            )}
          </div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Title</th>
                  <th>Status</th>
                  <th>Source</th>
                  <th>Language</th>
                  <th>Created</th>
                  <th>SHA-256</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <Link to={`/analyses/${a.id}`} style={{ color: 'var(--accent)', fontWeight: 600 }}>
                        {a.title}
                      </Link>
                      {a.notes && <div className="muted small">{a.notes}</div>}
                    </td>
                    <td><ScoreBadge kind="status" value={a.status} /></td>
                    <td className="muted small">{a.source_type}</td>
                    <td><span className="pill neutral">{a.language || 'en'}</span></td>
                    <td className="muted small">{fmtDate(a.created_at)}</td>
                    <td className="mono small muted">{a.input_hash?.slice(0, 12)}…</td>
                    <td>
                      <div className="row" style={{ justifyContent: 'flex-end' }}>
                        <Link className="btn sm ghost" to={`/analyses/${a.id}`}>Open</Link>
                        <button type="button" className="btn sm danger" onClick={() => setDeleteTarget(a)}>
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {deleteTarget && (
        <div
          className="modal-backdrop"
          onClick={() => {
            if (!deleting) setDeleteTarget(null)
          }}
        >
          <div
            className="modal"
            role="dialog"
            aria-modal="true"
            aria-labelledby="delete-analysis-title"
            style={{ maxWidth: 460 }}
            onClick={(e) => e.stopPropagation()}
          >
            <h2 id="delete-analysis-title" className="section-title" style={{ marginTop: 0 }}>
              Delete Analysis?
            </h2>
            <p className="card-sub" style={{ marginBottom: 16 }}>
              This permanently removes <strong>{deleteTarget.title}</strong> along with its model runs, claims, and verification findings.
            </p>
            <div className="row" style={{ justifyContent: 'flex-end' }}>
              <button type="button" className="btn ghost" onClick={() => setDeleteTarget(null)} disabled={deleting}>
                Cancel
              </button>
              <button type="button" className="btn danger" onClick={confirmDelete} disabled={deleting}>
                {deleting ? 'Deleting...' : 'Confirm Delete'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
