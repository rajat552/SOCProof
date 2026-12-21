import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, fmtDate, statusTone } from '../lib/api'

export default function Analyses() {
  const [items, setItems] = useState<any[]>([])
  const [q, setQ] = useState('')
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)

  async function load() {
    setLoading(true); setError('')
    try { const r = await api.listAnalyses(); setItems(r.data || []) }
    catch (e: any) { setError(e.message) } finally { setLoading(false) }
  }
  useEffect(() => { load() }, [])

  const filtered = items.filter(a => {
    const s = (a.title + ' ' + a.status + ' ' + a.source_type).toLowerCase()
    return s.includes(q.toLowerCase())
  })

  async function del(id: string) {
    if (!confirm('Delete this analysis and its runs?')) return
    try { await api.deleteAnalysis(id); setItems(items.filter(i => i.id !== id)) } catch (e: any) { alert(e.message) }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Analyses</h1>
          <p className="page-desc">All submitted alerts/events. Open an analysis to run a model and inspect verification findings.</p>
        </div>
        <Link className="btn primary" to="/analyses/new">New Analysis</Link>
      </div>
      <div className="card card-pad">
        <div className="spread" style={{marginBottom:12}}>
          <input className="input" style={{maxWidth:360}} placeholder="Filter by title, status, source..." value={q} onChange={e=>setQ(e.target.value)} />
          <button className="btn ghost" onClick={load}>Refresh</button>
        </div>
        {error && <div className="notice bad" style={{marginBottom:12}}>{error}</div>}
        {loading ? <div className="muted">Loading...</div> : filtered.length === 0 ? <div className="empty">No analyses found.</div> : (
          <div className="table-wrap"><table>
            <thead><tr><th>Title</th><th>Status</th><th>Source</th><th>Created</th><th>Hash</th><th></th></tr></thead>
            <tbody>
              {filtered.map(a => (
                <tr key={a.id}>
                  <td><Link to={`/analyses/${a.id}`} style={{color:'#8dc0ff', fontWeight:600}}>{a.title}</Link>{a.notes ? <div className="muted small">{a.notes}</div> : null}</td>
                  <td><span className={`pill ${statusTone(a.status)}`}>{a.status}</span></td>
                  <td className="muted">{a.source_type}</td>
                  <td className="muted small">{fmtDate(a.created_at)}</td>
                  <td className="mono small muted">{a.input_hash?.slice(0,12)}…</td>
                  <td><div className="row">
                    <Link className="btn ghost" to={`/analyses/${a.id}`}>Open</Link>
                    <button className="btn danger" onClick={()=>del(a.id)}>Delete</button>
                  </div></td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </div>
    </div>
  )
}
