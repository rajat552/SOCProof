export type Analysis = {
  id: string; title: string; source_type: string; raw_input: string;
  canonical_event: any; input_hash: string; language?: string; data_classification?: string;
  status: string; notes?: string | null;
  created_at: string; updated_at: string; runs?: any[];
}
export type Finding = {
  id: string; run_id: string; claim_id?: string | null; category: string; status: string;
  severity: string; title: string; claim_text?: string | null; field_path?: string | null;
  evidence?: any; reason_code: string; explanation: string; recommendation?: string | null;
  requires_human_review: boolean; review_status: string; reviewer_note?: string | null; created_at: string;
  reviews?: any[];
}
export type ModelRun = {
  id: string; analysis_id: string; provider: string; model_name: string; model_revision?: string | null;
  prompt_profile: string; prompt_version: string; prompt_sha256?: string | null;
  input_sha256?: string | null; output_sha256?: string | null; is_simulated?: boolean;
  provider_request_id?: string | null; input_tokens?: number | null; output_tokens?: number | null;
  status: string; parsed_report?: any; schema_valid: boolean;
  error_code?: string | null; error_message?: string | null; latency_ms?: number | null;
  verifier_version: string; attack_snapshot_version?: string | null;
  created_at: string; completed_at?: string | null;
  findings: Finding[];
  claims?: any[];
}

const BASE = import.meta.env.VITE_API_BASE || ''

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(BASE + path, {
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...(init?.headers || {}) },
    ...init,
  })
  const text = await res.text()
  let data: any = null
  try { data = text ? JSON.parse(text) : null } catch { data = { error: { message: text } } }
  if (!res.ok) {
    const msg = data?.error?.message || data?.detail || `Request failed (${res.status})`
    throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg))
  }
  return data as T
}

export const api = {
  health: () => req<any>('/api/v1/health'),
  config: () => req<any>('/api/v1/config'),
  models: () => req<{ data: { models: any[]; prompt_profiles: any[] } }>('/api/v1/models'),
  listAnalyses: (params?: { status?: string; source_type?: string }) => {
    const qs = new URLSearchParams()
    if (params?.status) qs.set('status', params.status)
    if (params?.source_type) qs.set('source_type', params.source_type)
    const q = qs.toString() ? `?${qs.toString()}` : ''
    return req<{ data: Analysis[]; meta: any }>(`/api/v1/analyses${q}`)
  },
  getAnalysis: (id: string) => req<{ data: Analysis }>(`/api/v1/analyses/${id}`),
  createAnalysis: (payload: any) => req<{ data: Analysis }>('/api/v1/analyses', { method: 'POST', body: JSON.stringify(payload) }),
  redactionPreview: (raw_input: string) => req<{ data: any }>('/api/v1/analyses/redaction-preview', { method: 'POST', body: JSON.stringify({ raw_input }) }),
  deleteAnalysis: (id: string) => req<any>(`/api/v1/analyses/${id}`, { method: 'DELETE' }),
  runModel: (id: string, payload: any) => req<{ data: ModelRun }>(`/api/v1/analyses/${id}/runs`, { method: 'POST', body: JSON.stringify(payload) }),
  getRun: (id: string) => req<{ data: ModelRun }>(`/api/v1/runs/${id}`),
  reverifyRun: (id: string) => req<{ data: ModelRun }>(`/api/v1/runs/${id}/verify`, { method: 'POST' }),
  exportRunUrl: (id: string, format: 'json' | 'csv' | 'markdown') => `${BASE}/api/v1/runs/${id}/export?format=${format}`,
  getFinding: (id: string) => req<{ data: Finding }>(`/api/v1/findings/${id}`),
  reviewFinding: (id: string, payload: any) => req<any>(`/api/v1/findings/${id}/review`, { method: 'POST', body: JSON.stringify(payload) }),
  listSuites: () => req<{ data: any[] }>('/api/v1/benchmarks/suites'),
  getSuite: (id: string) => req<{ data: any }>(`/api/v1/benchmarks/suites/${id}`),
  createSuite: (payload: any) => req<{ data: any }>('/api/v1/benchmarks/suites', { method: 'POST', body: JSON.stringify(payload) }),
  importSuiteCases: (suiteId: string, cases: any[]) => req<{ data: any }>(`/api/v1/benchmarks/suites/${suiteId}/cases/import`, { method: 'POST', body: JSON.stringify({ cases }) }),
  freezeSuite: (suiteId: string) => req<{ data: any }>(`/api/v1/benchmarks/suites/${suiteId}/freeze`, { method: 'POST' }),
  runBenchmark: (payload: any) => req<{ data: any }>('/api/v1/benchmarks/runs', { method: 'POST', body: JSON.stringify(payload) }),
  listBenchmarkRuns: () => req<{ data: any[] }>('/api/v1/benchmarks/runs'),
  getBenchmarkRun: (id: string) => req<{ data: any }>(`/api/v1/benchmarks/runs/${id}`),
  exportBenchmarkUrl: (id: string, format: 'json' | 'csv' | 'markdown') => `${BASE}/api/v1/benchmarks/runs/${id}/export?format=${format}`,
  listAttackSnapshots: () => req<{ data: any[] }>('/api/v1/references/attack'),
  activateAttackSnapshot: (id: string) => req<{ data: any }>(`/api/v1/references/attack/${id}/activate`, { method: 'POST' }),
  authMe: () => req<{ data: any }>('/api/v1/auth/me'),
  authLogin: (email: string, password: string) => req<{ data: any }>('/api/v1/auth/login', { method: 'POST', body: JSON.stringify({ email, password }) }),
  authLogout: () => req<{ data: any }>('/api/v1/auth/logout', { method: 'POST' }),
  async importAnalysis(file: File, title: string, notes: string, language = 'en') {
    const fd = new FormData()
    fd.append('file', file)
    fd.append('title', title)
    fd.append('notes', notes)
    fd.append('language', language)
    const res = await fetch(BASE + '/api/v1/analyses/import', { method: 'POST', credentials: 'include', body: fd })
    const data = await res.json()
    if (!res.ok) throw new Error(data?.error?.message || data?.detail || 'Import failed')
    return data
  },
}

export function fmtDate(s?: string | null) {
  if (!s) return '—'
  const d = new Date(s)
  if (Number.isNaN(d.getTime())) return s
  return d.toLocaleString()
}

export function statusTone(status: string) {
  switch (status) {
    case 'supported': case 'completed': case 'ok': case 'ready': case 'succeeded': return 'good'
    case 'unsupported': case 'contradicted': case 'failed': case 'schema_invalid': return 'bad'
    case 'not_assessable': case 'out_of_scope': case 'running': case 'queued': return 'warn'
    default: return 'neutral'
  }
}
