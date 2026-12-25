import { Link, useLocation, useNavigate } from 'react-router-dom'

export default function NotFound() {
  const location = useLocation()
  const navigate = useNavigate()

  function handleGoBack() {
    if (typeof window !== 'undefined' && window.history.length > 1) {
      navigate(-1)
    } else {
      navigate('/', { replace: true })
    }
  }

  return (
    <section className="not-found-wrap" aria-labelledby="not-found-heading">
      <div className="card not-found-card">
        <div className="not-found-visual" aria-hidden="true">
          <svg
            width="64"
            height="64"
            viewBox="0 0 64 64"
            fill="none"
            xmlns="http://www.w3.org/2000/svg"
            className="not-found-shield"
          >
            <path
              d="M32 6L54 14V30C54 44.2 44.6 55.8 32 59C19.4 55.8 10 44.2 10 30V14L32 6Z"
              stroke="var(--accent)"
              strokeWidth="2.5"
              fill="var(--accent-glow)"
            />
            <circle cx="32" cy="31" r="11" stroke="var(--bad)" strokeWidth="2" strokeDasharray="3 3" />
            <path d="M27.5 26.5L36.5 35.5M36.5 26.5L27.5 35.5" stroke="var(--bad)" strokeWidth="2.4" strokeLinecap="round" />
          </svg>
        </div>

        <div className="not-found-code" aria-label="Error 404">
          404
        </div>
        <h1 id="not-found-heading" className="not-found-title">
          Page Not Found
        </h1>
        <p className="not-found-desc">
          The requested route <code className="not-found-path">{location.pathname}</code> does not exist or could not be
          verified in this SOCProof workspace.
        </p>

        <div className="not-found-actions">
          <Link to="/" className="btn primary">
            Back to Dashboard
          </Link>
          <button type="button" className="btn" onClick={handleGoBack}>
            Go Back
          </button>
        </div>

        <nav className="not-found-links" aria-label="Alternative workspace routes">
          <span className="muted">Quick navigation:</span>
          <Link to="/analyses/new" className="btn sm ghost">
            New Analysis
          </Link>
          <Link to="/adversary" className="btn sm ghost">
            Adversary Lab
          </Link>
          <Link to="/benchmarks" className="btn sm ghost">
            Benchmarks
          </Link>
        </nav>
      </div>
    </section>
  )
}
