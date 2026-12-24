import { useCallback, useEffect, useState } from 'react'
import ScoreBadge from '../components/ScoreBadge'
import { api, fmtDate, type AttackTechniqueHit } from '../lib/api'

function extractTechniquesFromPayload(parsed: any): Array<Record<string, any>> {
  if (Array.isArray(parsed)) return parsed
  if (Array.isArray(parsed?.techniques)) return parsed.techniques
  if (Array.isArray(parsed?.objects)) {
    // Support raw STIX 2.1 bundle objects[]
    return parsed.objects
      .filter((obj: any) => obj?.type === 'attack-pattern' && !obj?.revoked && !obj?.x_mitre_deprecated)
      .map((obj: any) => {
        const ext = (obj.external_references || []).find((r: any) => r.source_name === 'mitre-attack')
        const tactics = (obj.kill_chain_phases || []).map((k: any) => k.phase_name).filter(Boolean)
        return {
          id: ext?.external_id || obj.id,
          name: obj.name || '',
          tactics,
          platforms: obj.x_mitre_platforms || [],
          description: obj.description || '',
          revoked: Boolean(obj.revoked),
          deprecated: Boolean(obj.x_mitre_deprecated),
        }
      })
      .filter((t: any) => Boolean(t.id))
  }
  return []
}

export default function References() {
  const [snapshots, setSnapshots] = useState<any[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [msg, setMsg] = useState('')

  // Search Techniques
  const [searchQuery, setSearchQuery] = useState('T1059')
  const [searchResults, setSearchResults] = useState<AttackTechniqueHit[]>([])
  const [searching, setSearching] = useState(false)
  const [hasSearched, setHasSearched] = useState(false)

  // Import STIX / JSON Snapshot
  const [importVersion, setImportVersion] = useState('')
  const [importDomain, setImportDomain] = useState('enterprise-attack')
  const [importSource, setImportSource] = useState('stix-json-import')
  const [importSetDefault, setImportSetDefault] = useState(false)
  const [importJsonText, setImportJsonText] = useState('')
  const [importing, setImporting] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const r = await api.listAttackSnapshots()
      setSnapshots(r.data || [])
    } catch (e: any) {
      setError(e?.message || 'Failed to load ATT&CK snapshots')
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    load()
  }, [load])

  async function activate(id: string) {
    setMsg('')
    setError('')
    try {
      await api.activateAttackSnapshot(id)
      setMsg('Active ATT&CK snapshot updated for deterministic verification.')
      await load()
    } catch (e: any) {
      setError(e?.message || 'Failed to activate snapshot')
    }
  }

  async function runSearch(e?: React.FormEvent) {
    if (e) e.preventDefault()
    if (!searchQuery.trim()) return
    setSearching(true)
    setError('')
    try {
      const activeSnap = snapshots.find((s) => s.is_default)
      const res = await api.searchAttackTechniques(searchQuery.trim(), activeSnap?.id)
      setSearchResults(res.data || [])
      setHasSearched(true)
    } catch (e: any) {
      setError(e?.message || 'Technique search failed')
    } finally {
      setSearching(false)
    }
  }

  async function handleFileUpload(file: File | null) {
    if (!file) return
    try {
      const txt = await file.text()
      setImportJsonText(txt)
      if (!importVersion.trim()) {
        setImportVersion(file.name.replace(/\.json$/i, ''))
      }
    } catch (e: any) {
      setError(e?.message || 'Failed to read snapshot file')
    }
  }

  async function handleImportSnapshot(e: React.FormEvent) {
    e.preventDefault()
    setError('')
    setMsg('')
    setImporting(true)
    try {
      const parsed = JSON.parse(importJsonText)
      const techniques = extractTechniquesFromPayload(parsed)
      if (techniques.length === 0) {
        throw new Error('No ATT&CK techniques or STIX attack-pattern objects found in JSON.')
      }
      const version = importVersion.trim() || parsed.version || `custom-${Date.now()}`
      const res = await api.importAttackSnapshot({
        domain: importDomain.trim() || parsed.domain || 'enterprise-attack',
        version,
        source: importSource.trim() || parsed.source || 'manual-import',
        techniques,
        set_default: importSetDefault,
      })
      setMsg(`Imported ATT&CK snapshot "${res.data?.version || version}" with ${res.data?.object_count ?? techniques.length} active technique(s).`)
      setImportVersion('')
      setImportJsonText('')
      await load()
    } catch (e: any) {
      setError(e?.message || 'Failed to import ATT&CK snapshot')
    } finally {
      setImporting(false)
    }
  }

  return (
    <div className="stack" style={{ gap: 18 }}>
      <div className="page-head" style={{ marginBottom: 4 }}>
        <div>
          <h1 className="page-title">MITRE ATT&amp;CK &amp; ATLAS Reference Versions</h1>
          <p className="page-desc">
            Manage pinned MITRE ATT&amp;CK snapshots (706+ active techniques), search canonical technique definitions, and import STIX 2.1 or simplified JSON snapshots.
          </p>
        </div>
        <button type="button" className="btn ghost" onClick={load}>Refresh</button>
      </div>

      {error && <div className="notice bad">{error}</div>}
      {msg && <div className="notice good">{msg}</div>}

      {/* Installed Snapshots */}
      <div className="card card-pad">
        <h2 className="card-title">Installed ATT&amp;CK Snapshots</h2>
        <p className="card-sub" style={{ marginBottom: 14 }}>
          Every verification run pins the active snapshot version and SHA-256 digest.
        </p>

        {loading ? (
          <div className="stack">
            <div className="skeleton" style={{ width: '60%' }} />
            <div className="skeleton" style={{ width: '90%' }} />
          </div>
        ) : snapshots.length === 0 ? (
          <div className="empty">No ATT&amp;CK snapshots registered.</div>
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
                    <td style={{ fontWeight: 700 }} className="mono">{s.version}</td>
                    <td className="muted">{s.domain}</td>
                    <td className="mono">{s.object_count}</td>
                    <td className="mono small muted">{s.sha256?.slice(0, 16)}…</td>
                    <td className="muted small">{fmtDate(s.imported_at)}</td>
                    <td>
                      {s.is_default ? (
                        <span className="pill good">active default</span>
                      ) : (
                        <span className="pill neutral">available</span>
                      )}
                    </td>
                    <td>
                      {!s.is_default && (
                        <button type="button" className="btn sm ghost" onClick={() => activate(s.id)}>
                          Activate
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

      <div className="grid grid-2" style={{ gap: 16 }}>
        {/* Search Techniques */}
        <div className="card card-pad">
          <h2 className="card-title">Search Canonical ATT&amp;CK Techniques</h2>
          <p className="card-sub" style={{ marginBottom: 12 }}>
            Query active snapshot by technique ID (e.g. <code>T1059.001</code>, <code>T1110</code>) or keyword (e.g. <code>powershell</code>, <code>brute force</code>).
          </p>
          <form onSubmit={runSearch} className="row" style={{ marginBottom: 14 }}>
            <input
              type="search"
              className="input"
              style={{ flex: 1 }}
              aria-label="Search ATT&CK techniques"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search ID, name, or tactic..."
            />
            <button type="submit" className="btn primary" disabled={searching}>
              {searching ? 'Searching...' : 'Search'}
            </button>
          </form>

          {!hasSearched ? (
            <div className="empty">Enter an ATT&amp;CK ID or keyword to inspect canonical definitions.</div>
          ) : searchResults.length === 0 ? (
            <div className="empty">No matching techniques found.</div>
          ) : (
            <div className="list" style={{ maxHeight: 380, overflowY: 'auto' }}>
              {searchResults.map((t, idx) => (
                <div key={`${t.technique_id}-${idx}`} className="finding">
                  <div className="spread" style={{ marginBottom: 4 }}>
                    <div className="row" style={{ gap: 8 }}>
                      <ScoreBadge kind="atlas" value={t.technique_id} />
                      <strong>{t.name}</strong>
                    </div>
                    {t.deprecated && <span className="pill bad">deprecated</span>}
                  </div>
                  {(t.tactics || (t.tactic ? [t.tactic] : [])).length > 0 && (
                    <div className="row" style={{ gap: 6, marginTop: 4 }}>
                      {(t.tactics || (t.tactic ? [t.tactic] : [])).map((tac) => (
                        <span key={tac} className="pill neutral" style={{ fontSize: 11 }}>{tac}</span>
                      ))}
                    </div>
                  )}
                  {t.description && (
                    <div className="muted small" style={{ marginTop: 6 }}>
                      {t.description.length > 180 ? `${t.description.slice(0, 180)}…` : t.description}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Import STIX / JSON Snapshot */}
        <div className="card card-pad">
          <h2 className="card-title">Import STIX 2.1 / JSON Snapshot</h2>
          <p className="card-sub" style={{ marginBottom: 12 }}>
            Upload or paste a STIX 2.1 bundle (<code>objects[]</code>) or simplified snapshot (<code>techniques[]</code>). Revoked &amp; deprecated techniques are filtered automatically.
          </p>
          <form onSubmit={handleImportSnapshot}>
            <div className="grid grid-2" style={{ gap: 10 }}>
              <div className="field">
                <label htmlFor="snap-version">Snapshot Version</label>
                <input
                  id="snap-version"
                  className="input mono"
                  value={importVersion}
                  onChange={(e) => setImportVersion(e.target.value)}
                  placeholder="e.g. v20.1-custom"
                  required
                />
              </div>
              <div className="field">
                <label htmlFor="snap-domain">Domain</label>
                <input
                  id="snap-domain"
                  className="input mono"
                  value={importDomain}
                  onChange={(e) => setImportDomain(e.target.value)}
                />
              </div>
            </div>

            <div className="field">
              <label htmlFor="snap-file">Upload Snapshot JSON File (optional)</label>
              <input
                id="snap-file"
                type="file"
                className="input"
                accept=".json"
                onChange={(e) => handleFileUpload(e.target.files?.[0] || null)}
              />
            </div>

            <div className="field">
              <label htmlFor="snap-json">STIX 2.1 / Snapshot JSON</label>
              <textarea
                id="snap-json"
                value={importJsonText}
                onChange={(e) => setImportJsonText(e.target.value)}
                style={{ minHeight: 150 }}
                placeholder='{"version": "20.1-custom", "techniques": [{"id": "T1059.001", "name": "PowerShell", "tactics": ["execution"]}]}'
                spellCheck={false}
                required
              />
            </div>

            <div className="spread">
              <label className="row" style={{ margin: 0, cursor: 'pointer', gap: 8 }}>
                <input
                  type="checkbox"
                  checked={importSetDefault}
                  onChange={(e) => setImportSetDefault(e.target.checked)}
                  style={{ width: 16, height: 16 }}
                />
                <span className="small">Activate as default snapshot immediately</span>
              </label>
              <button type="submit" className="btn primary" disabled={importing}>
                {importing ? 'Importing...' : 'Import Snapshot'}
              </button>
            </div>
          </form>
        </div>
      </div>
    </div>
  )
}
