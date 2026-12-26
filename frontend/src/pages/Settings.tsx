import { useEffect, useState } from 'react'
import ScoreBadge from '../components/ScoreBadge'
import ThemeToggle from '../components/ThemeToggle'
import { api, type ModelConnectionTestResult } from '../lib/api'

const TEST_PROVIDER_PRESETS: Record<string, { defaultModel: string; defaultBaseUrl: string }> = {
  mock: { defaultModel: 'mock-soc-analyst-v1', defaultBaseUrl: '' },
  ollama: { defaultModel: 'llama3.1:8b', defaultBaseUrl: 'http://localhost:11434/v1' },
  gemini: { defaultModel: 'gemini-3-flash-preview', defaultBaseUrl: 'https://generativelanguage.googleapis.com/v1beta/openai' },
  groq: { defaultModel: 'llama-3.3-70b-versatile', defaultBaseUrl: 'https://api.groq.com/openai/v1' },
  openrouter: { defaultModel: 'openai/gpt-4o-mini', defaultBaseUrl: 'https://openrouter.ai/api/v1' },
  openai: { defaultModel: 'gpt-4o-mini', defaultBaseUrl: 'https://api.openai.com/v1' },
  openai_compatible: { defaultModel: 'gpt-4o-mini', defaultBaseUrl: '' },
}

export default function Settings() {
  const [health, setHealth] = useState<any>(null)
  const [config, setConfig] = useState<any>(null)
  const [error, setError] = useState('')

  // Connection tester state (api_key kept in memory only)
  const [provider, setProvider] = useState('mock')
  const [modelName, setModelName] = useState('mock-soc-analyst-v1')
  const [baseUrl, setBaseUrl] = useState('')
  const [apiKey, setApiKey] = useState('')
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState<ModelConnectionTestResult | null>(null)

  useEffect(() => {
    ;(async () => {
      try {
        const [h, c] = await Promise.all([api.health(), api.config()])
        setHealth(h.data)
        setConfig(c.data)
      } catch (e: any) {
        setError(e?.message || 'Failed to load system settings')
      }
    })()
  }, [])

  function handleProviderChange(nextProvider: string) {
    setProvider(nextProvider)
    const preset = TEST_PROVIDER_PRESETS[nextProvider]
    setModelName(preset?.defaultModel || '')
    setBaseUrl(preset?.defaultBaseUrl || '')
    setTestResult(null)
  }

  async function runConnectionTest(e: React.FormEvent) {
    e.preventDefault()
    setTesting(true)
    setError('')
    setTestResult(null)
    try {
      const res = await api.testModelConnection({
        provider,
        model_name: modelName.trim() || undefined,
        base_url: baseUrl.trim() || undefined,
        api_key: apiKey.trim() || undefined,
      })
      setTestResult(res.data)
    } catch (e: any) {
      setTestResult({
        ok: false,
        provider,
        model_name: modelName,
        error: e?.message || 'Connection test failed',
      })
    } finally {
      setTesting(false)
    }
  }

  return (
    <div className="stack" style={{ gap: 18 }}>
      <div className="page-head" style={{ marginBottom: 4 }}>
        <div>
          <h1 className="page-title">Settings, Providers &amp; Security Posture</h1>
          <p className="page-desc">
            Test live multi-provider model connectivity, inspect database &amp; ATT&amp;CK health, toggle theme, and review redaction/CSRF guardrails.
          </p>
        </div>
        <ThemeToggle />
      </div>

      {error && <div className="notice bad">{error}</div>}

      {/* Live Multi-Provider Connection Tester */}
      <div className="card card-pad">
        <div className="spread" style={{ marginBottom: 12 }}>
          <div>
            <h2 className="card-title" style={{ margin: 0 }}>Live Multi-Provider Connection Tester</h2>
            <p className="card-sub">
              Verify provider reachability and authentication without persisting API keys to disk or database.
            </p>
          </div>
          {testResult && (
            <ScoreBadge
              kind="verdict"
              value={testResult.ok ? 'PASS' : 'FAIL'}
              label={testResult.ok ? 'Connected' : 'Failed'}
            />
          )}
        </div>

        <form onSubmit={runConnectionTest}>
          <div className="grid grid-4" style={{ gap: 12 }}>
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="test-provider">Provider</label>
              <select
                id="test-provider"
                className="input"
                value={provider}
                onChange={(e) => handleProviderChange(e.target.value)}
              >
                <option value="mock">mock (Local)</option>
                <option value="ollama">ollama (Local)</option>
                <option value="gemini">gemini</option>
                <option value="groq">groq</option>
                <option value="openrouter">openrouter</option>
                <option value="openai">openai</option>
                <option value="openai_compatible">openai_compatible</option>
              </select>
            </div>
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="test-model">Model Name</label>
              <input
                id="test-model"
                className="input mono"
                value={modelName}
                onChange={(e) => setModelName(e.target.value)}
                placeholder="e.g. gpt-4o-mini"
              />
            </div>
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="test-baseurl">Base URL (optional)</label>
              <input
                id="test-baseurl"
                className="input mono"
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder="https://api.openai.com/v1"
              />
            </div>
            <div className="field" style={{ marginBottom: 0 }}>
              <label htmlFor="test-apikey">API Key (memory only)</label>
              <input
                id="test-apikey"
                type="password"
                className="input mono"
                value={apiKey}
                onChange={(e) => setApiKey(e.target.value)}
                placeholder="Optional runtime key"
                autoComplete="off"
              />
            </div>
          </div>

          <div className="row" style={{ marginTop: 14 }}>
            <button type="submit" className="btn primary" disabled={testing}>
              {testing ? 'Testing Connection...' : 'Test Model Connection'}
            </button>
          </div>
        </form>

        {testResult && (
          <div className={`notice ${testResult.ok ? 'good' : 'bad'}`} style={{ marginTop: 14 }}>
            <div className="spread">
              <strong>
                {testResult.ok ? 'Connection Verified' : 'Connection Error'} — {testResult.provider} /{' '}
                <span className="mono">{testResult.model_name}</span>
              </strong>
              {testResult.latency_ms !== undefined && testResult.latency_ms !== null && (
                <span className="mono small">{testResult.latency_ms} ms</span>
              )}
            </div>
            {(testResult.message || testResult.error) && (
              <div className="small" style={{ marginTop: 6 }}>
                {testResult.message || testResult.error}
              </div>
            )}
          </div>
        )}
      </div>

      {/* System Health & Configuration */}
      <div className="grid grid-2" style={{ gap: 16 }}>
        <div className="card card-pad">
          <h2 className="card-title">Runtime Configuration</h2>
          <p className="card-sub" style={{ marginBottom: 12 }}>Server-side configuration values (secrets never exposed).</p>
          {!config ? (
            <div className="skeleton" style={{ width: '75%' }} />
          ) : (
            <div className="kv">
              <div className="k">App</div><div>{config.app_name}</div>
              <div className="k">Environment</div><div>{config.env}</div>
              <div className="k">Default Provider</div><div>{config.provider}</div>
              <div className="k">Default Model</div><div className="mono small">{config.model_name}</div>
              <div className="k">Live configured</div>
              <div>
                <span className={`pill ${config.live_configured ? 'good' : 'warn'}`}>
                  {String(config.live_configured)}
                </span>
              </div>
              <div className="k">Auth enabled</div><div>{String(config.auth_enabled)}</div>
              <div className="k">Max upload bytes</div><div className="mono small">{config.max_upload_bytes}</div>
            </div>
          )}
        </div>

        <div className="card card-pad">
          <h2 className="card-title">Database &amp; Reference Health</h2>
          <p className="card-sub" style={{ marginBottom: 12 }}>Live dependency and ATT&amp;CK snapshot status.</p>
          {!health ? (
            <div className="skeleton" style={{ width: '75%' }} />
          ) : (
            <div className="kv">
              <div className="k">API Status</div>
              <div><ScoreBadge kind="status" value={health.status} /></div>
              <div className="k">Database</div>
              <div>
                <span className={`pill ${health.database?.ok ? 'good' : 'bad'}`}>
                  {health.database?.ok ? 'ok' : 'error'}
                </span>
              </div>
              <div className="k">ATT&amp;CK Snapshot</div>
              <div>
                <span className={`pill ${health.attack_snapshot?.loaded ? 'good' : 'warn'}`}>
                  {health.attack_snapshot?.loaded ? 'loaded' : 'missing'}
                </span>{' '}
                <span className="muted small mono">{health.attack_snapshot?.version}</span>
              </div>
              <div className="k">Active Techniques</div>
              <div className="mono">{health.attack_snapshot?.technique_count ?? 0}</div>
              <div className="k">Snapshot Path</div>
              <div className="mono small">{health.attack_snapshot?.path}</div>
            </div>
          )}
        </div>
      </div>

      {/* Security & Redaction Posture Summary */}
      <div className="card card-pad">
        <div className="spread" style={{ marginBottom: 12 }}>
          <div>
            <h2 className="card-title" style={{ margin: 0 }}>Security, Redaction &amp; Theme Posture</h2>
            <p className="card-sub">Built-in guardrails protecting telemetry, credentials, and SOC workflows.</p>
          </div>
          <ThemeToggle compact />
        </div>
        <div className="grid grid-2" style={{ gap: 12 }}>
          <div className="notice">
            <strong>CSRF &amp; Session Guard:</strong> State-changing API requests automatically attach <code>X-CSRF-Token</code> with HTTP-only session cookies when authentication is enabled.
          </div>
          <div className="notice">
            <strong>In-Memory Runtime Keys:</strong> Provider API keys entered in the UI live strictly in React component state and are scrubbed from backend error diagnostics.
          </div>
          <div className="notice">
            <strong>Pre-Save Redaction &amp; External Gate:</strong> Telemetry is syntax-checked and scanned for emails/secrets prior to persistence, and external live providers require explicit <code>external_sharing_confirmed</code> opt-in.
          </div>
          <div className="notice warn">
            <strong>Non-Execution Safety Boundary:</strong> SOCProof verifies AI reports and recommends human-gated remediation diffs; it never executes containment commands autonomously.
          </div>
        </div>
      </div>
    </div>
  )
}
