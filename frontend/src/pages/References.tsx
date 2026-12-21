import { useEffect, useState } from 'react'
import { api, fmtDate } from '../lib/api'

export default function References() {
  const [snapshots, setSnapshots] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')

  async function load() {
    setLoading(true)
    setError('')
    try {
      const r = await api.listAttackSnapshots()
      setSnapshots(r.data || [])
    } catch (e: any) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { load() }, [])

  async function activate(id: string) {
    setMsg('')
    setError('')
    try {
      await api.activateAttackSnapshot(id)
      setMsg('Default ATT&CK snapshot updated for future runs.')
      await load()
    } catch (e: any) {
      setError(e.message)
    }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Reference Versions</h1>
          <p className="page-desc">
            Manage pinned MITRE ATT&CK snapshots used by the deterministic ATT&CK verifier. Historical runs remain pinned to their original snapshot.
          </p>
        </div>
        <button className="btn ghost" onClick={load}>Refresh</button>
      </div>

      {error && <div className="notice bad" style={{ marginBottom: 16 }}>{error}</div>}
      {msg && <div className="notice" style={{ marginBottom: 16 }}>{msg}</div>}

      <div className="card card-pad">
        <h2 className="card-title">Installed ATT&CK Snapshots</h2>
        <p className="card-sub" style={{ marginBottom: 14 }}>
          Every verification run records the exact snapshot version and SHA-256 hash.
        </p>

        {loading ? (
          <div className="stack">
            <div className="skeleton" style={{ width: '60%' }} />
            <div className="skeleton" style={{ width: '90%' }} />
          </div>
        ) : snapshots.length === 0 ? (
          <div className="empty">No ATT&CK snapshots registered.</div>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Version</th>
                  <th>Domain</th>
                  <th>Techniques</th>
                  <th>SHA-256</th>
                  <th>Imported</th>
                  <th>Status</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {snapshots.map((s) => (
                  <tr key={s.id}>
                    <td style={{ fontWeight: 600 }} className="mono">{s.version}</td>
                    <td className="muted">{s.domain}</td>
                    <td>{s.object_count}</td>
                    <td className="mono small muted">{s.sha256?.slice(0, 16)}…</td>
                    <td className="muted small">{fmtDate(s.imported_at)}</td>
                    <td>
                      {s.is_default ? (
                        <span className="pill good">default</span>
                      ) : (
                        <span className="pill neutral">available</span>
                      )}
                    </td>
                    <td>
                      {!s.is_default && (
                        <button className="btn ghost" onClick={() => activate(s.id)}>
                          Set as default
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}
