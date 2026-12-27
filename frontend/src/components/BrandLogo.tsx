type BrandLogoProps = {
  variant?: 'full' | 'compact' | 'icon'
  size?: number
  subtitle?: string
  className?: string
}

export function BrandMark({ size = 34 }: { size?: number }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
      className="brand-svg"
    >
      <defs>
        <linearGradient id="sp-brand-grad" x1="8" y1="6" x2="56" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#3b82f6" />
          <stop offset="100%" stopColor="#14b8a6" />
        </linearGradient>
      </defs>
      <path
        d="M32 5L54 13.5V30.5C54 44.6 44.6 56.2 32 59.5C19.4 56.2 10 44.6 10 30.5V13.5L32 5Z"
        fill="url(#sp-brand-grad)"
        fillOpacity="0.14"
        stroke="url(#sp-brand-grad)"
        strokeWidth="3.2"
        strokeLinejoin="round"
      />
      <circle cx="30" cy="30" r="11" stroke="var(--accent, #3b82f6)" strokeWidth="2.6" />
      <path d="M38 38L44.5 44.5" stroke="var(--accent-2, #14b8a6)" strokeWidth="3.2" strokeLinecap="round" />
      <path
        d="M25.5 30.2L28.8 33.5L35.2 26.8"
        stroke="var(--good, #22c55e)"
        strokeWidth="3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  )
}

export default function BrandLogo({
  variant = 'full',
  size = 34,
  subtitle = 'Evidence-first AI verification',
  className = '',
}: BrandLogoProps) {
  if (variant === 'icon') {
    return <BrandMark size={size} />
  }

  return (
    <div className={`brand ${className}`.trim()}>
      <div className="brand-mark-wrap" style={{ width: size, height: size }}>
        <BrandMark size={size} />
      </div>
      <div>
        <div className="brand-name">SOCProof</div>
        {variant === 'full' && subtitle && <div className="brand-sub">{subtitle}</div>}
      </div>
    </div>
  )
}
