import { useEffect, useState } from 'react'

export type ThemeMode = 'dark' | 'light'

const THEME_STORAGE_KEY = 'socproof_theme'

export function getInitialTheme(): ThemeMode {
  if (typeof document !== 'undefined') {
    const attr = document.documentElement.dataset.theme
    if (attr === 'light' || attr === 'dark') return attr
  }
  if (typeof window !== 'undefined') {
    try {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY)
      if (saved === 'light' || saved === 'dark') return saved
    } catch {
      // Ignore storage access errors in restricted environments.
    }
  }
  return 'dark'
}

export function applyTheme(theme: ThemeMode) {
  if (typeof document !== 'undefined') {
    document.documentElement.dataset.theme = theme
  }
  if (typeof window !== 'undefined') {
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme)
    } catch {
      // Ignore storage access errors.
    }
  }
}

export type ThemeToggleProps = {
  compact?: boolean
  className?: string
  onChange?: (theme: ThemeMode) => void
}

/**
 * Dual-theme toggle between Cyber-Ops Dark (#090f1c) and Executive Light (#f8fafc).
 * Persists preference to localStorage and syncs document.documentElement.dataset.theme.
 */
export function ThemeToggle({ compact = false, className = '', onChange }: ThemeToggleProps) {
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme)

  useEffect(() => {
    applyTheme(theme)
  }, [theme])

  const nextTheme: ThemeMode = theme === 'dark' ? 'light' : 'dark'
  const label = theme === 'dark' ? 'Cyber-Ops Dark' : 'Executive Light'

  function handleToggle() {
    setTheme(nextTheme)
    applyTheme(nextTheme)
    onChange?.(nextTheme)
  }

  return (
    <button
      type="button"
      className={`theme-toggle no-print ${className}`.trim()}
      onClick={handleToggle}
      aria-label={`Switch to ${nextTheme === 'light' ? 'Executive Light' : 'Cyber-Ops Dark'} theme`}
      aria-pressed={theme === 'light'}
      title={`Current: ${label}. Click to switch to ${nextTheme === 'light' ? 'Executive Light' : 'Cyber-Ops Dark'}.`}
    >
      {theme === 'dark' ? (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
          <path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" />
        </svg>
      ) : (
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" aria-hidden="true">
          <circle cx="12" cy="12" r="5" />
          <line x1="12" y1="1" x2="12" y2="3" />
          <line x1="12" y1="21" x2="12" y2="23" />
          <line x1="4.22" y1="4.22" x2="5.64" y2="5.64" />
          <line x1="18.36" y1="18.36" x2="19.78" y2="19.78" />
          <line x1="1" y1="12" x2="3" y2="12" />
          <line x1="21" y1="12" x2="23" y2="12" />
          <line x1="4.22" y1="19.78" x2="5.64" y2="18.36" />
          <line x1="18.36" y1="5.64" x2="19.78" y2="4.22" />
        </svg>
      )}
      {!compact && <span>{label}</span>}
    </button>
  )
}

export default ThemeToggle
