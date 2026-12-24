import { statusTone, type Verdict } from '../lib/api'

export type ScoreBadgeKind = 'verdict' | 'status' | 'trail' | 'atlas' | 'score'

export type ScoreBadgeProps = {
  kind?: ScoreBadgeKind
  value: string | number
  label?: string
  confidence?: number | null
  title?: string
  className?: string
}

function normalizeVerdict(val: string | number): Verdict {
  const upper = String(val || '').trim().toUpperCase()
  if (upper === 'PASS' || upper === 'GO' || upper === 'SUPPORTED' || upper === 'VERIFIED') return 'PASS'
  if (upper === 'FAIL' || upper === 'NO-GO' || upper === 'NOGO' || upper === 'CONTRADICTED' || upper === 'UNSUPPORTED') {
    return 'FAIL'
  }
  return 'WARN'
}

export function VerdictBadge({
  value,
  label,
  title,
  className = '',
}: {
  value: Verdict | string
  label?: string
  title?: string
  className?: string
}) {
  const verdict = normalizeVerdict(value)
  const cls = verdict === 'PASS' ? 'verdict-pass' : verdict === 'FAIL' ? 'verdict-fail' : 'verdict-warn'

  return (
    <span
      className={`verdict-pill ${cls} ${className}`.trim()}
      title={title || `Go/No-Go Verdict: ${verdict}`}
      aria-label={`Verdict ${verdict}`}
    >
      {verdict === 'PASS' && (
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" aria-hidden="true">
          <polyline points="20 6 9 17 4 12" />
        </svg>
      )}
      {verdict === 'WARN' && (
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" aria-hidden="true">
          <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
          <line x1="12" y1="9" x2="12" y2="13" />
          <line x1="12" y1="17" x2="12.01" y2="17" />
        </svg>
      )}
      {verdict === 'FAIL' && (
        <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" aria-hidden="true">
          <circle cx="12" cy="12" r="10" />
          <line x1="15" y1="9" x2="9" y2="15" />
          <line x1="9" y1="9" x2="15" y2="15" />
        </svg>
      )}
      <span>{label ? `${label}: ${verdict}` : verdict}</span>
    </span>
  )
}

export function StatusBadge({
  value,
  label,
  title,
  className = '',
}: {
  value: string
  label?: string
  title?: string
  className?: string
}) {
  const tone = statusTone(value)
  const display = (value || 'unknown').replace(/_/g, ' ')
  return (
    <span className={`pill ${tone} ${className}`.trim()} title={title || `Verification status: ${display}`}>
      {label ? `${label}: ${display}` : display}
    </span>
  )
}

export function TrailBadge({
  value,
  title,
  className = '',
}: {
  value: string
  title?: string
  className?: string
}) {
  return (
    <span className={`trail-badge ${className}`.trim()} title={title || `Patronus TRAIL error category: ${value}`}>
      <span aria-hidden="true">TRAIL</span>
      <span>{value}</span>
    </span>
  )
}

export function AtlasBadge({
  value,
  framework,
  title,
  className = '',
}: {
  value: string
  framework?: 'ATLAS' | 'ATT&CK'
  title?: string
  className?: string
}) {
  const tag = framework || (String(value).toUpperCase().startsWith('AML') ? 'ATLAS' : 'ATT&CK')
  return (
    <span className={`atlas-badge ${className}`.trim()} title={title || `MITRE ${tag}: ${value}`}>
      <span>{tag}</span>
      <span>{value}</span>
    </span>
  )
}

/**
 * Unified badge component for Go/No-Go verdicts (PASS/WARN/FAIL),
 * claim verification statuses, TRAIL localization codes, MITRE ATLAS/ATT&CK IDs,
 * and numeric confidence/score pills.
 */
export function ScoreBadge({ kind = 'status', value, label, confidence, title, className = '' }: ScoreBadgeProps) {
  if (kind === 'verdict') {
    return <VerdictBadge value={String(value)} label={label} title={title} className={className} />
  }
  if (kind === 'trail') {
    return <TrailBadge value={String(value)} title={title} className={className} />
  }
  if (kind === 'atlas') {
    return <AtlasBadge value={String(value)} title={title} className={className} />
  }
  if (kind === 'score') {
    const num = typeof value === 'number' ? value : Number(value)
    const isPct = !Number.isNaN(num) && num <= 1 && num >= 0
    const formatted = Number.isNaN(num) ? String(value) : isPct ? `${(num * 100).toFixed(1)}%` : String(num)
    const tone = Number.isNaN(num)
      ? 'neutral'
      : (isPct ? num >= 0.8 : num >= 80)
        ? 'good'
        : (isPct ? num >= 0.5 : num >= 50)
          ? 'warn'
          : 'bad'
    return (
      <span className={`pill ${tone} ${className}`.trim()} title={title}>
        {label ? `${label}: ${formatted}` : formatted}
        {confidence !== null && confidence !== undefined && !Number.isNaN(confidence) && (
          <span className="muted small">({Math.round(confidence * 100)}% conf)</span>
        )}
      </span>
    )
  }

  return <StatusBadge value={String(value)} label={label} title={title} className={className} />
}

export default ScoreBadge
