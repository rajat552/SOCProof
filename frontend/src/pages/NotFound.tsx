import { Link, useLocation, useNavigate } from 'react-router-dom'
import { BrandMark } from '../components/BrandLogo'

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
          <BrandMark size={56} />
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
