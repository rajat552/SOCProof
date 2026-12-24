import { useEffect, useMemo, useState } from 'react'
import type { DiffLine, Finding } from '../lib/api'
import { AtlasBadge, ScoreBadge, StatusBadge, TrailBadge } from './ScoreBadge'

export type ProofClaimItem = {
  id?: string
  claim_key?: string
  original_text?: string
  normalized_proposition?: string
  claim_type?: string
  evidence_refs?: string[]
}

export type ProofRemediationInfo = {
  summary?: string
  diff?: DiffLine[] | string
  patched_report?: Record<string, any> | null
}

export type ProofInspectorProps = {
  findings: Finding[]
  claims?: ProofClaimItem[]
  canonicalEvent?: Record<string, any> | null
  parsedReport?: Record<string, any> | null
  remediation?: ProofRemediationInfo | null
  selectedId?: string | null
  onSelect?: (finding: Finding) => void
  onResolveEvidencePath?: (path: string) => void
  onInspectFinding?: (findingId: string) => void
  className?: string
}

/**
 * Resolves a dot/bracket JSON path (e.g. "network.src_ip", "$.process.argv[0]", "canonical_event.host.name")
 * against a target object, returning { found, value, normalizedPath }.
 */
export function resolveJsonPath(
  root: any,
  rawPath: string | null | undefined,
): { found: boolean; value: any; normalizedPath: string } {
  if (!rawPath || typeof rawPath !== 'string') {
    return { found: false, value: undefined, normalizedPath: '' }
  }
  let cleaned = rawPath.trim()
  if (cleaned.startsWith('$.')) cleaned = cleaned.slice(2)
  else if (cleaned.startsWith('$')) cleaned = cleaned.slice(1)
  if (cleaned.startsWith('canonical_event.')) cleaned = cleaned.slice('canonical_event.'.length)
  if (cleaned.startsWith('event.')) cleaned = cleaned.slice('event.'.length)

  if (!root || typeof root !== 'object') {
    return { found: false, value: undefined, normalizedPath: cleaned }
  }
  if (!cleaned) {
    return { found: true, value: root, normalizedPath: '$' }
  }

  // Tokenize dot notation and [index] brackets
  const tokens: Array<string | number> = []
  const re = /([^.[\]]+)|\[(\d+)\]/g
  let match: RegExpExecArray | null
  while ((match = re.exec(cleaned)) !== null) {
    if (match[1] !== undefined) tokens.push(match[1])
    else if (match[2] !== undefined) tokens.push(Number(match[2]))
  }

  let cur: any = root
  for (const tok of tokens) {
    if (cur === null || cur === undefined) {
      return { found: false, value: undefined, normalizedPath: cleaned }
    }
    if (typeof tok === 'number') {
      if (Array.isArray(cur) && tok >= 0 && tok < cur.length) {
        cur = cur[tok]
      } else {
        return { found: false, value: undefined, normalizedPath: cleaned }
      }
    } else if (typeof cur === 'object' && tok in cur) {
      cur = cur[tok]
    } else {
      return { found: false, value: undefined, normalizedPath: cleaned }
    }
  }
  return { found: true, value: cur, normalizedPath: cleaned }
}

function normalizeDiffLines(diff?: DiffLine[] | string): DiffLine[] {
  if (!diff) return []
  if (Array.isArray(diff)) return diff
  return diff
    .split('\n')
    .filter((l) => l.length > 0)
    .map((line) => {
      if (line.startsWith('+') && !line.startsWith('+++')) return { type: 'add' as const, text: line.slice(1) }
      if (line.startsWith('-') && !line.startsWith('---')) return { type: 'del' as const, text: line.slice(1) }
      return { type: 'ctx' as const, text: line }
    })
}

const STATUS_FILTERS = ['all', 'contradicted', 'unsupported', 'supported', 'not_assessable'] as const

/**
 * Interactive Split-Pane Claim-by-Claim Proof Inspector.
 * Left pane: color-coded claims, IOCs, and ATT&CK findings.
 * Right pane: clickable ground-truth JSON telemetry paths, TRAIL error localization, and remediation diff.
 */
export function ProofInspector({
  findings,
  claims = [],
  canonicalEvent = null,
  parsedReport = null,
  remediation = null,
  selectedId,
  onSelect,
  onResolveEvidencePath,
  onInspectFinding,
  className = '',
}: ProofInspectorProps) {
  const [statusFilter, setStatusFilter] = useState<string>('all')
  const [query, setQuery] = useState('')
  const [internalSelectedId, setInternalSelectedId] = useState<string | null>(findings[0]?.id ?? null)
  const [activePath, setActivePath] = useState<string>('')

  const effectiveSelectedId = selectedId !== undefined ? selectedId : internalSelectedId

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase()
    return findings.filter((f) => {
      if (statusFilter !== 'all' && f.status !== statusFilter) return false
      if (!q) return true
      const hay = [f.title, f.claim_text, f.category, f.reason_code, f.field_path, f.trail_category, f.atlas_technique]
        .filter(Boolean)
        .join(' ')
        .toLowerCase()
      return hay.includes(q)
    })
  }, [findings, statusFilter, query])

  const selected = useMemo(() => {
    if (!filtered.length) return findings.find((f) => f.id === effectiveSelectedId) || null
    return filtered.find((f) => f.id === effectiveSelectedId) || filtered[0]
  }, [filtered, findings, effectiveSelectedId])

  const matchedClaim = useMemo(() => {
    if (!selected?.claim_id) return null
    return claims.find((c) => c.claim_key === selected.claim_id || c.id === selected.claim_id) || null
  }, [claims, selected])

  const candidatePaths = useMemo(() => {
    if (!selected) return []
    const raw: string[] = []
    if (selected.field_path) raw.push(selected.field_path)
    if (Array.isArray(selected.evidence?.evidence_refs)) raw.push(...selected.evidence.evidence_refs)
    if (Array.isArray(selected.evidence?.matched_paths)) raw.push(...selected.evidence.matched_paths)
    if (typeof selected.evidence?.telemetry_path === 'string') raw.push(selected.evidence.telemetry_path)
    if (Array.isArray(matchedClaim?.evidence_refs)) raw.push(...matchedClaim.evidence_refs)
    return Array.from(new Set(raw.filter((p) => typeof p === 'string' && p.trim().length > 0)))
  }, [selected, matchedClaim])

  useEffect(() => {
    if (candidatePaths.length > 0) {
      setActivePath(candidatePaths[0])
    } else {
      setActivePath('')
    }
  }, [selected?.id, candidatePaths.join('|')])

  const resolvedTelemetry = useMemo(() => {
    if (!activePath) return { found: false, value: undefined, normalizedPath: '' }
    const fromEvent = resolveJsonPath(canonicalEvent, activePath)
    if (fromEvent.found) return fromEvent
    return resolveJsonPath(parsedReport, activePath)
  }, [activePath, canonicalEvent, parsedReport])

  const diffLines = useMemo(() => normalizeDiffLines(remediation?.diff), [remediation?.diff])

  const counts = useMemo(() => {
    return findings.reduce<Record<string, number>>((acc, f) => {
      acc[f.status] = (acc[f.status] || 0) + 1
      return acc
    }, {})
  }, [findings])

  function handleSelectFinding(f: Finding) {
    setInternalSelectedId(f.id)
    onSelect?.(f)
  }

  function handleClickPath(path: string) {
    setActivePath(path)
    onResolveEvidencePath?.(path)
  }

  return (
    <div className={`proof-inspector ${className}`.trim()}>
      {/* Left Pane: Claims, IOCs & ATT&CK Checks */}
      <section className="proof-pane" aria-label="Claims and Verification Findings">
        <div className="proof-pane-head">
          <div>
            <h3 className="card-title" style={{ margin: 0 }}>Claim-by-Claim Checks ({filtered.length})</h3>
            <p className="card-sub">Select any claim, IOC, or ATT&amp;CK mapping to inspect ground-truth proof.</p>
          </div>
          <div className="row">
            <span className="pill bad">Flagged {(counts.contradicted || 0) + (counts.unsupported || 0)}</span>
            <span className="pill good">Verified {counts.supported || 0}</span>
          </div>
        </div>

        <div style={{ padding: '12px 14px', borderBottom: '1px solid var(--line-soft)' }}>
          <div className="tabs" style={{ marginBottom: 10 }}>
            {STATUS_FILTERS.map((s) => (
              <button
                key={s}
                type="button"
                className={`tab ${statusFilter === s ? 'active' : ''}`}
                onClick={() => setStatusFilter(s)}
              >
                {s === 'all' ? `all (${findings.length})` : `${s.replace(/_/g, ' ')} (${counts[s] || 0})`}
              </button>
            ))}
          </div>
          <input
            type="search"
            className="input"
            aria-label="Filter claims, IOCs, or TRAIL codes"
            placeholder="Search claims, IOCs, ATT&CK IDs, or field paths..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>

        <div className="proof-pane-body">
          {filtered.length === 0 ? (
            <div className="empty">No matching claims or findings.</div>
          ) : (
            <div className="proof-claim-list" role="listbox" aria-label="Verification Claims">
              {filtered.map((f) => {
                const isSelected = selected?.id === f.id
                const statusClass = `status-${f.status || 'not_assessable'}`
                const trailCode = f.trail_category || (f.status !== 'supported' ? f.reason_code : null)
                const atlasMatch = f.atlas_technique || (f.category === 'attack_technique' ? f.claim_id : null)

                return (
                  <button
                    key={f.id}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    className={`proof-claim-item ${statusClass} ${isSelected ? 'selected' : ''}`}
                    onClick={() => handleSelectFinding(f)}
                  >
                    <div className="spread" style={{ marginBottom: 6 }}>
                      <div className="row" style={{ gap: 6 }}>
                        <StatusBadge value={f.status} />
                        <span className="pill neutral">{f.category}</span>
                        {atlasMatch && <AtlasBadge value={String(atlasMatch)} />}
                        {trailCode && f.status !== 'supported' && <TrailBadge value={String(trailCode)} />}
                      </div>
                      <span className="muted small mono">{f.severity}</span>
                    </div>
                    <div className="finding-title" style={{ marginBottom: 4 }}>{f.title}</div>
                    {f.claim_text && (
                      <div className="small muted" style={{ lineHeight: 1.45 }}>
                        {f.claim_text.length > 140 ? `${f.claim_text.slice(0, 140)}…` : f.claim_text}
                      </div>
                    )}
                    {f.field_path && (
                      <div className="mono small" style={{ marginTop: 6, color: 'var(--accent)' }}>
                        ↳ {f.field_path}
                      </div>
                    )}
                  </button>
                )
              })}
            </div>
          )}
        </div>
      </section>

      {/* Right Pane: Ground-Truth Telemetry Path, TRAIL Localization & Remediation */}
      <section className="proof-pane" aria-label="Ground-Truth Telemetry and TRAIL Proof">
        <div className="proof-pane-head">
          <div>
            <h3 className="card-title" style={{ margin: 0 }}>Evidence Path &amp; TRAIL Proof</h3>
            <p className="card-sub">Resolved telemetry, error localization, and remediation guidance.</p>
          </div>
          {selected && onInspectFinding && (
            <button type="button" className="btn sm ghost no-print" onClick={() => onInspectFinding(selected.id)}>
              Review / Dispute
            </button>
          )}
        </div>

        <div className="proof-pane-body">
          {!selected ? (
            <div className="empty">Select a claim on the left to inspect its evidence proof.</div>
          ) : (
            <div className="stack">
              <div className="spread">
                <div className="row" style={{ gap: 8 }}>
                  <StatusBadge value={selected.status} />
                  <ScoreBadge
                    kind="verdict"
                    value={
                      selected.status === 'supported'
                        ? 'PASS'
                        : selected.status === 'not_assessable' || selected.status === 'out_of_scope'
                          ? 'WARN'
                          : 'FAIL'
                    }
                  />
                  <span className="pill neutral">sev: {selected.severity}</span>
                </div>
                <span className="mono small muted">{selected.reason_code}</span>
              </div>

              <div>
                <h4 className="finding-title" style={{ fontSize: 15, marginBottom: 6 }}>{selected.title}</h4>
                {selected.claim_text && (
                  <div className="proof-evidence-box">
                    <div className="muted small" style={{ marginBottom: 4, fontWeight: 600 }}>AI Claim Statement</div>
                    <div className="mono small">{selected.claim_text}</div>
                  </div>
                )}
              </div>

              {/* Clickable Evidence Paths */}
              <div>
                <div className="muted small" style={{ marginBottom: 6, fontWeight: 600 }}>
                  Ground-Truth Telemetry Paths (click to resolve)
                </div>
                {candidatePaths.length === 0 ? (
                  <div className="notice warn">
                    No evidence JSON path cited for this claim. Ungrounded claims are treated as unverifiable/unsupported.
                  </div>
                ) : (
                  <div className="row" style={{ gap: 8, marginBottom: 10 }}>
                    {candidatePaths.map((p) => (
                      <button
                        key={p}
                        type="button"
                        className={`proof-json-path ${activePath === p ? 'active' : ''}`}
                        onClick={() => handleClickPath(p)}
                      >
                        <span>$</span>
                        <span>{p}</span>
                      </button>
                    ))}
                  </div>
                )}

                {activePath && (
                  <div className="proof-evidence-box" style={{ marginTop: 8 }}>
                    <div className="spread" style={{ marginBottom: 6 }}>
                      <span className="mono small" style={{ color: 'var(--accent)' }}>
                        Resolved: $.{resolvedTelemetry.normalizedPath || activePath}
                      </span>
                      <span className={`pill ${resolvedTelemetry.found ? 'good' : 'bad'}`}>
                        {resolvedTelemetry.found ? 'Found in Telemetry' : 'Missing in Telemetry'}
                      </span>
                    </div>
                    {resolvedTelemetry.found ? (
                      <pre className="pre" style={{ maxHeight: 180 }}>
                        {typeof resolvedTelemetry.value === 'string'
                          ? resolvedTelemetry.value
                          : JSON.stringify(resolvedTelemetry.value, null, 2)}
                      </pre>
                    ) : (
                      <div className="small muted">
                        Path <span className="mono">{activePath}</span> does not exist in canonical telemetry.
                      </div>
                    )}
                  </div>
                )}
              </div>

              {/* TRAIL Error Localization */}
              <div className="trail-box">
                <div className="spread" style={{ marginBottom: 6 }}>
                  <span style={{ fontWeight: 700, fontSize: 13 }}>TRAIL Error Localization</span>
                  <TrailBadge value={selected.trail_category || selected.reason_code || 'VERIFIER_TRACE'} />
                </div>
                <div className="small" style={{ lineHeight: 1.55 }}>{selected.explanation}</div>
                {selected.evidence && Object.keys(selected.evidence).length > 0 && (
                  <details style={{ marginTop: 8 }}>
                    <summary className="small mono" style={{ cursor: 'pointer', fontWeight: 600 }}>
                      Inspect Verifier Evidence Payload
                    </summary>
                    <pre className="pre" style={{ marginTop: 8, maxHeight: 160 }}>
                      {JSON.stringify(selected.evidence, null, 2)}
                    </pre>
                  </details>
                )}
              </div>

              {/* Remediation Tip & Diff */}
              {(selected.recommendation || remediation?.summary || diffLines.length > 0) && (
                <div className="remediation-box">
                  <div style={{ fontWeight: 700, fontSize: 13, marginBottom: 6 }}>Remediation Guidance</div>
                  {selected.recommendation && (
                    <div className="small" style={{ lineHeight: 1.55 }}>{selected.recommendation}</div>
                  )}
                  {remediation?.summary && (
                    <div className="small" style={{ marginTop: 6, lineHeight: 1.55 }}>{remediation.summary}</div>
                  )}
                  {diffLines.length > 0 && (
                    <div className="diff-viewer" style={{ marginTop: 10, maxHeight: 200 }}>
                      {diffLines.map((line, i) => (
                        <div
                          key={i}
                          className={`diff-line ${line.type === 'add' ? 'diff-add' : line.type === 'del' ? 'diff-del' : 'diff-ctx'}`}
                        >
                          <span className="diff-gutter" aria-hidden="true">
                            {line.type === 'add' ? '+' : line.type === 'del' ? '-' : ' '}
                          </span>
                          <span>{line.text}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      </section>
    </div>
  )
}

export default ProofInspector
