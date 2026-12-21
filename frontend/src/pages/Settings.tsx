import { useEffect, useState } from 'react'
import { api } from '../lib/api'

export default function Settings() {
  const [health, setHealth] = useState<any>(null)
  const [config, setConfig] = useState<any>(null)
  const [error, setError] = useState('')

  useEffect(() => {
    (async () => {
      try {
        const [h, c] = await Promise.all([api.health(), api.config()])
        setHealth(h.data); setConfig(c.data)
      } catch (e: any) { setError(e.message) }
    })()
  }, [])

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">Settings & System</h1>
          <p className="page-desc">Runtime configuration, model provider status, and verification references. Secrets are never displayed.</p>
        </div>
      </div>

      {error && <div className="notice bad" style={{marginBottom:16}}>{error}</div>}

      <div className="grid grid-2">
        <div className="card card-pad">
          <h2 className="card-title">Configuration</h2>
          <p className="card-sub" style={{marginBottom:12}}>Safe server-side configuration values.</p>
          {!config ? <div className="muted">Loading...</div> : (
            <div className="kv">
              <div className="k">App</div><div>{config.app_name}</div>
              <div className="k">Environment</div><div>{config.env}</div>
              <div className="k">Provider</div><div>{config.provider}</div>
              <div className="k">Model</div><div className="mono">{config.model_name}</div>
              <div className="k">Live configured</div><div><span className={`pill ${config.live_configured ? 'good':'warn'}`}>{String(config.live_configured)}</span></div>
              <div className="k">Auth enabled</div><div>{String(config.auth_enabled)}</div>
              <div className="k">Max upload bytes</div><div>{config.max_upload_bytes}</div>
            </div>
          )}
        </div>

        <div className="card card-pad">
          <h2 className="card-title">Health</h2>
          <p className="card-sub" style={{marginBottom:12}}>Dependency and reference status.</p>
          {!health ? <div className="muted">Loading...</div> : (
            <div className="kv">
              <div className="k">Status</div><div><span className={`pill ${health.status==='ok'?'good':'warn'}`}>{health.status}</span></div>
              <div className="k">Database</div><div><span className={`pill ${health.database?.ok?'good':'bad'}`}>{health.database?.ok ? 'ok' : 'error'}</span></div>
              <div className="k">ATT&CK snapshot</div><div><span className={`pill ${health.attack_snapshot?.loaded?'good':'warn'}`}>{health.attack_snapshot?.loaded ? 'loaded' : 'missing'}</span> <span className="muted small">{health.attack_snapshot?.version}</span></div>
              <div className="k">Techniques</div><div>{health.attack_snapshot?.technique_count ?? 0}</div>
              <div className="k">Snapshot path</div><div className="mono small">{health.attack_snapshot?.path}</div>
            </div>
          )}
          <div className="footer-note">To enable a live model, set MODEL_PROVIDER=openai_compatible, MODEL_BASE_URL, MODEL_API_KEY, and MODEL_NAME in the server environment. Never place API keys in frontend code.</div>
        </div>
      </div>

      <div className="card card-pad" style={{marginTop:16}}>
        <h2 className="card-title">Operational Notes</h2>
        <div className="stack">
          <div className="notice"><strong>Mock mode.</strong> Default mode uses a deterministic local mock adapter so the full workflow can be demonstrated without external credentials.</div>
          <div className="notice"><strong>Live mode.</strong> When configured, the backend calls the real provider server-side and stores run provenance (provider, model, prompt profile, timestamps, schema validity).</div>
          <div className="notice warn"><strong>Safety boundary.</strong> SOCProof verifies AI output; it does not execute remediation actions, isolate hosts, or modify production systems.</div>
        </div>
      </div>
    </div>
  )
}
