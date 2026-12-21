import { useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api } from '../lib/api'

const SAMPLE = `{
  "event_id": "evt-1001",
  "timestamp": "2026-12-21T10:15:00Z",
  "host": "FIN-WKS-01",
  "user": "alice",
  "process_name": "powershell.exe",
  "command_line": "powershell.exe -NoP -W Hidden -EncodedCommand SQBFAFgA...",
  "destination_ip": "198.51.100.20",
  "destination_port": 443,
  "url": "https://198.51.100.20/payload.ps1"
}`

export default function NewAnalysis() {
  const nav = useNavigate()
  const [title, setTitle] = useState('')
  const [sourceType, setSourceType] = useState('manual')
  const [language, setLanguage] = useState('en')
  const [classification, setClassification] = useState('demo')
  const [rawInput, setRawInput] = useState(SAMPLE)
  const [notes, setNotes] = useState('')
  const [file, setFile] = useState<File | null>(null)
  const [redactionInfo, setRedactionInfo] = useState<any>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  async function previewRedaction() {
    setError('')
    try {
      const r = await api.redactionPreview(rawInput)
      setRedactionInfo(r.data)
    } catch (e: any) {
      setError(e.message)
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault()
    setError('')
    setLoading(true)
    try {
      let res: any
      if (file) {
        res = await api.importAnalysis(file, title || file.name, notes, language)
      } else {
        res = await api.createAnalysis({
          title: title || 'Untitled analysis',
          source_type: sourceType,
          raw_input: rawInput,
          language,
          data_classification: classification,
          notes,
        })
      }
      nav(`/analyses/${res.data.id}`)
    } catch (e: any) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div>
      <div className="page-head">
        <div>
          <h1 className="page-title">New Analysis</h1>
          <p className="page-desc">
            Submit a security alert/event for verification. The event is normalized, stored, and can be evaluated by a real or simulated model adapter.
          </p>
        </div>
      </div>

      <div className="split">
        <div className="card card-pad">
          <form onSubmit={submit}>
            <div className="field">
              <label htmlFor="analysis-title">Title</label>
              <input
                id="analysis-title"
                className="input"
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="e.g. Suspicious PowerShell download"
              />
            </div>

            <div className="grid grid-3" style={{ gap: 12 }}>
              <div className="field">
                <label htmlFor="source-type">Source type</label>
                <select id="source-type" className="input" value={sourceType} onChange={(e) => setSourceType(e.target.value)}>
                  <option value="manual">Manual / JSON</option>
                  <option value="json">JSON</option>
                  <option value="jsonl">JSONL</option>
                  <option value="csv">CSV</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="analysis-lang">Language</label>
                <select id="analysis-lang" className="input" value={language} onChange={(e) => setLanguage(e.target.value)}>
                  <option value="en">English (en)</option>
                  <option value="hi">Hindi (hi)</option>
                  <option value="other">Other / Bilingual</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="analysis-class">Classification</label>
                <select id="analysis-class" className="input" value={classification} onChange={(e) => setClassification(e.target.value)}>
                  <option value="demo">Demo</option>
                  <option value="synthetic">Synthetic</option>
                  <option value="sensitive">Sensitive</option>
                </select>
              </div>
            </div>

            <div className="field">
              <label htmlFor="file-import">Import file (optional — JSON, JSONL, CSV)</label>
              <input
                id="file-import"
                className="input"
                type="file"
                accept=".json,.jsonl,.csv,.txt"
                onChange={(e) => setFile(e.target.files?.[0] || null)}
              />
              <div className="help">Selecting a file does not automatically call an external GenAI provider.</div>
            </div>

            <div className="field">
              <label htmlFor="raw-payload">Event / alert payload</label>
              <textarea id="raw-payload" value={rawInput} onChange={(e) => setRawInput(e.target.value)} spellCheck={false} />
              <div className="help">Paste JSON, JSONL, or CSV content. Treat event content as untrusted data; do not include secrets.</div>
            </div>

            <div className="field">
              <label htmlFor="analysis-notes">Notes (optional)</label>
              <input
                id="analysis-notes"
                className="input"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="Context for this analysis"
              />
            </div>

            {error && <div className="notice bad" style={{ marginBottom: 12 }}>{error}</div>}

            <div className="row">
              <button className="btn primary" type="submit" disabled={loading}>
                {loading ? 'Saving...' : 'Create Analysis'}
              </button>
              <button type="button" className="btn" onClick={previewRedaction}>
                Preview Redaction
              </button>
              <button
                type="button"
                className="btn ghost"
                onClick={() => {
                  setRawInput(SAMPLE)
                  setTitle('Suspicious PowerShell download (demo)')
                  setFile(null)
                  setRedactionInfo(null)
                }}
              >
                Load sample
              </button>
            </div>
          </form>
        </div>

        <div className="stack">
          <div className="card card-pad">
            <h2 className="card-title">What happens next</h2>
            <p className="card-sub">SOCProof keeps model output separate from verification evidence.</p>
            <div className="stack" style={{ marginTop: 14 }}>
              <div className="notice"><strong>1. Normalize.</strong> The raw event is parsed and stored as a canonical payload with the original preserved.</div>
              <div className="notice"><strong>2. Generate.</strong> A model adapter (simulated mock or configured live provider) produces a structured SOC investigation report.</div>
              <div className="notice"><strong>3. Verify.</strong> Deterministic checks evaluate IOCs, ATT&amp;CK IDs, severity consistency, atomic claim grounding, and action safety.</div>
              <div className="notice warn"><strong>Safety note.</strong> SOCProof never executes containment or remediation actions. High-impact suggestions are flagged for human approval.</div>
            </div>
          </div>

          {redactionInfo && (
            <div className="card card-pad">
              <h2 className="card-title">Redaction Preview</h2>
              <p className="card-sub" style={{ marginBottom: 10 }}>
                Detected {redactionInfo.redaction_count} potentially sensitive pattern(s) (emails/credentials).
              </p>
              <pre className="pre" style={{ maxHeight: 240 }}>{redactionInfo.redacted_preview}</pre>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
