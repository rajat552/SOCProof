import type { DiffLine, Verdict } from '../lib/api'
import { StatusBadge, VerdictBadge } from './ScoreBadge'

export type ComparisonMetricRow = {
  key: string
  label: string
  category?: string
  leftValue: string | number | null | undefined
  rightValue: string | number | null | undefined
  format?: 'percent' | 'number' | 'ms' | 'text' | 'status'
  higherIsBetter?: boolean
  description?: string
}

export type ComparisonClaimDiff = {
  claimKey: string
  text: string
  leftStatus: string
  rightStatus: string
  deltaNote?: string
}

export type ComparisonMatrixProps = {
  title?: string
  subtitle?: string
  leftLabel: string
  rightLabel: string
  leftSubtitle?: string
  rightSubtitle?: string
  leftVerdict?: Verdict | string | null
  rightVerdict?: Verdict | string | null
  rows: ComparisonMetricRow[]
  claimDiffs?: ComparisonClaimDiff[]
  textDiff?: {
    title?: string
    lines: DiffLine[]
  } | null
  className?: string
}

function formatCell(value: string | number | null | undefined, format: ComparisonMetricRow['format']): string {
  if (value === null || value === undefined || value === '') return '—'
  if (format === 'percent') {
    const n = Number(value)
    if (Number.isNaN(n)) return String(value)
    const pct = n <= 1 && n >= -1 ? n * 100 : n
    return `${pct.toFixed(1)}%`
  }
  if (format === 'ms') {
    const n = Number(value)
    return Number.isNaN(n) ? String(value) : `${Math.round(n)} ms`
  }
  return String(value)
}

function computeDelta(row: ComparisonMetricRow): { text: string; tone: 'delta-up' | 'delta-down' | 'delta-neutral'; rightBetter: boolean } | null {
  if (row.leftValue === null || row.leftValue === undefined || row.rightValue === null || row.rightValue === undefined) {
    return null
  }
  if (row.format === 'status' || row.format === 'text') {
    const same = String(row.leftValue) === String(row.rightValue)
    return {
      text: same ? 'unchanged' : `${row.leftValue} → ${row.rightValue}`,
      tone: 'delta-neutral',
      rightBetter: false,
    }
  }
  const a = Number(row.leftValue)
  const b = Number(row.rightValue)
  if (Number.isNaN(a) || Number.isNaN(b)) return null

  const diff = b - a
  if (Math.abs(diff) < 1e-6) {
    return { text: '0.0', tone: 'delta-neutral', rightBetter: false }
  }

  let formatted = ''
  if (row.format === 'percent') {
    const pts = Math.abs(a) <= 1 && Math.abs(b) <= 1 ? diff * 100 : diff
    formatted = `${pts > 0 ? '+' : ''}${pts.toFixed(1)} pp`
  } else if (row.format === 'ms') {
    formatted = `${diff > 0 ? '+' : ''}${Math.round(diff)} ms`
  } else {
    formatted = `${diff > 0 ? '+' : ''}${Number.isInteger(diff) ? diff : diff.toFixed(2)}`
  }

  if (row.higherIsBetter === undefined) {
    return { text: formatted, tone: 'delta-neutral', rightBetter: false }
  }

  const improved = row.higherIsBetter ? diff > 0 : diff < 0
  return {
    text: formatted,
    tone: improved ? 'delta-up' : 'delta-down',
    rightBetter: improved,
  }
}

/**
 * Side-by-side Comparison Matrix for evaluating Model A vs Model B,
 * Baseline vs Hardened/Remediated runs, or EN vs HI multilingual parity.
 */
export function ComparisonMatrix({
  title = 'Side-by-Side Comparison Matrix',
  subtitle,
  leftLabel,
  rightLabel,
  leftSubtitle,
  rightSubtitle,
  leftVerdict,
  rightVerdict,
  rows,
  claimDiffs = [],
  textDiff = null,
  className = '',
}: ComparisonMatrixProps) {
  return (
    <div className={`stack ${className}`.trim()}>
      <div className="card card-pad">
        <div className="spread" style={{ marginBottom: 14 }}>
          <div>
            <h2 className="card-title">{title}</h2>
            {subtitle && <p className="card-sub">{subtitle}</p>}
          </div>
          <div className="row">
            {leftVerdict && <VerdictBadge value={leftVerdict} label={leftLabel} />}
            {rightVerdict && <VerdictBadge value={rightVerdict} label={rightLabel} />}
          </div>
        </div>

        <div className="comparison-matrix-wrap">
          <table className="comparison-matrix">
            <thead>
              <tr>
                <th>Metric / Dimension</th>
                <th>
                  <div>{leftLabel}</div>
                  {leftSubtitle && <div className="muted small" style={{ textTransform: 'none', fontWeight: 400 }}>{leftSubtitle}</div>}
                </th>
                <th>
                  <div>{rightLabel}</div>
                  {rightSubtitle && <div className="muted small" style={{ textTransform: 'none', fontWeight: 400 }}>{rightSubtitle}</div>}
                </th>
                <th>Delta</th>
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 ? (
                <tr>
                  <td colSpan={4} className="muted" style={{ textAlign: 'center', padding: 20 }}>
                    No comparable metrics available.
                  </td>
                </tr>
              ) : (
                rows.map((row) => {
                  const delta = computeDelta(row)
                  return (
                    <tr key={row.key}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{row.label}</div>
                        {row.description && <div className="muted small">{row.description}</div>}
                      </td>
                      <td>
                        {row.format === 'status' ? (
                          <StatusBadge value={String(row.leftValue || 'unknown')} />
                        ) : (
                          <span className="mono">{formatCell(row.leftValue, row.format)}</span>
                        )}
                      </td>
                      <td className={delta?.rightBetter ? 'matrix-cell-best' : undefined}>
                        {row.format === 'status' ? (
                          <StatusBadge value={String(row.rightValue || 'unknown')} />
                        ) : (
                          <span className="mono">{formatCell(row.rightValue, row.format)}</span>
                        )}
                      </td>
                      <td>
                        {delta ? (
                          <span className={`metric-delta ${delta.tone}`}>{delta.text}</span>
                        ) : (
                          <span className="muted small">—</span>
                        )}
                      </td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {claimDiffs.length > 0 && (
        <div className="card card-pad">
          <h3 className="section-title">Claim &amp; IOC Status Shifts</h3>
          <div className="comparison-matrix-wrap">
            <table className="comparison-matrix">
              <thead>
                <tr>
                  <th>Claim / Entity</th>
                  <th>{leftLabel}</th>
                  <th>{rightLabel}</th>
                  <th>Shift</th>
                </tr>
              </thead>
              <tbody>
                {claimDiffs.map((cd) => (
                  <tr key={cd.claimKey}>
                    <td>
                      <div className="mono small" style={{ fontWeight: 600 }}>{cd.claimKey}</div>
                      <div className="small">{cd.text}</div>
                    </td>
                    <td><StatusBadge value={cd.leftStatus} /></td>
                    <td><StatusBadge value={cd.rightStatus} /></td>
                    <td className="small muted">{cd.deltaNote || (cd.leftStatus === cd.rightStatus ? 'Unchanged' : `${cd.leftStatus} → ${cd.rightStatus}`)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {textDiff && textDiff.lines.length > 0 && (
        <div className="card card-pad">
          <h3 className="section-title">{textDiff.title || 'Remediation & Output Diff'}</h3>
          <div className="diff-viewer" role="region" aria-label="Diff Viewer">
            {textDiff.lines.map((line, idx) => (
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
    </div>
  )
}

export default ComparisonMatrix
