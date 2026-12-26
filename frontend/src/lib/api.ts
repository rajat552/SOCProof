export type Verdict = 'PASS' | 'WARN' | 'FAIL'
export type VerificationStatus = 'supported' | 'contradicted' | 'unsupported' | 'not_assessable' | 'out_of_scope'

export type Analysis = {
  id: string
  title: string
  source_type: string
  raw_input: string
  canonical_event: any
  input_hash: string
  language?: string
  data_classification?: string
  status: string
  notes?: string | null
  created_at: string
  updated_at: string
  runs?: any[]
}

export type Finding = {
  id: string
  run_id: string
  claim_id?: string | null
  category: string
  status: string
  severity: string
  title: string
  claim_text?: string | null
  field_path?: string | null
  evidence?: any
  reason_code: string
  explanation: string
  recommendation?: string | null
  requires_human_review: boolean
  review_status: string
  reviewer_note?: string | null
  trail_category?: string | null
  atlas_technique?: string | null
  created_at: string
  reviews?: any[]
}

export type ModelRun = {
  id: string
  analysis_id: string
  provider: string
  model_name: string
  model_revision?: string | null
  prompt_profile: string
  prompt_version: string
  prompt_sha256?: string | null
  input_sha256?: string | null
  output_sha256?: string | null
  is_simulated?: boolean
  provider_request_id?: string | null
  input_tokens?: number | null
  output_tokens?: number | null
  status: string
  parsed_report?: any
  schema_valid: boolean
  error_code?: string | null
  error_message?: string | null
  latency_ms?: number | null
  verifier_version: string
  attack_snapshot_version?: string | null
  verdict?: Verdict | string | null
  confidence?: number | null
  created_at: string
  completed_at?: string | null
  findings: Finding[]
  claims?: any[]
}

export type AuthUser = {
  id: string
  email: string
  display_name: string
  role: string
  auth_enabled?: boolean
}

export type AuthStatusResponse = {
  authenticated: boolean
  auth_enabled: boolean
  user: AuthUser | null
}

export type ModelConnectionTestPayload = {
  provider?: string
  base_url?: string
  api_key?: string
  model_name?: string
  timeout_seconds?: number
}

export type ModelConnectionTestResult = {
  ok: boolean
  provider: string
  model_name: string
  latency_ms?: number | null
  message?: string
  error?: string | null
}

export type RemediateRunPayload = {
  prompt_profile?: string
  auto_reverify?: boolean
  target_finding_ids?: string[]
}

export type DiffLine = {
  type: 'add' | 'del' | 'ctx'
  text: string
  line_number?: number
}

export type RemediateRunResult = {
  original_run_id: string
  remediated_run?: ModelRun
  remediated_report?: any
  diff?: DiffLine[] | string
  summary?: string
  resolved_count?: number
  remaining_count?: number
  verdict?: Verdict | string
}

export type ComparisonMetricDelta = {
  metric: string
  label?: string
  run_a: number | string | null
  run_b: number | string | null
  delta?: number | string | null
  improved?: boolean | null
}

export type RunComparisonResult = {
  analysis_id: string
  run_a: ModelRun
  run_b: ModelRun
  verdict_a?: Verdict | string
  verdict_b?: Verdict | string
  metrics?: ComparisonMetricDelta[] | Record<string, any>
  claim_diffs?: Array<{
    claim_key: string
    text: string
    status_a: string
    status_b: string
    delta_note?: string
  }>
  report_diff?: DiffLine[]
}

export type AdversaryPreset = {
  id: string
  name: string
  category: string
  atlas_id?: string
  attack_id?: string
  description: string
  severity?: string
  payload_template?: Record<string, any>
}

export type AdversaryStressTestPayload = {
  analysis_id?: string
  preset_id?: string
  attack_vector?: string
  target_provider?: string
  target_model?: string
  prompt_profile?: string
  custom_injection?: string
  language?: string
}

export type DatasetSummary = {
  id: string
  name: string
  description?: string
  source?: string
  record_count: number
  provenance?: string
  languages?: string[]
  is_blind?: boolean
  sha256?: string
}

export type DatasetDetail = DatasetSummary & {
  samples: any[]
  schema_fields?: string[]
  category_counts?: Record<string, number>
}

export type JobStatus = {
  id: string
  job_type: string
  target_id: string
  status: 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled' | string
  attempt_count: number
  max_attempts: number
  progress?: number | null
  error_code?: string | null
  error_message?: string | null
  created_at: string
  started_at?: string | null
  completed_at?: string | null
}

export type AttackImportPayload = {
  domain?: string
  version: string
  source?: string
  techniques: Array<Record<string, any>>
  set_default?: boolean
}

export type AttackTechniqueHit = {
  technique_id: string
  name: string
  tactic?: string
  tactics?: string[]
  description?: string
  snapshot_version?: string
  deprecated?: boolean
}

const BASE = import.meta.env.VITE_API_BASE || ''
const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

let cachedCsrfToken: string | null =
  typeof sessionStorage !== 'undefined' ? sessionStorage.getItem('socproof_csrf_tok') : null
let cachedSessionToken: string | null =
  typeof sessionStorage !== 'undefined' ? sessionStorage.getItem('socproof_session_tok') : null

function readCookie(name: string): string | null {
  if (typeof document === 'undefined' || !document.cookie) return null
  const prefix = `${name}=`
  const parts = document.cookie.split(';')
  for (const part of parts) {
    const trimmed = part.trim()
    if (trimmed.startsWith(prefix)) {
      try {
        return decodeURIComponent(trimmed.slice(prefix.length))
      } catch {
        return trimmed.slice(prefix.length)
      }
    }
  }
  return null
}

export function getCsrfToken(): string | null {
  return readCookie('socproof_csrf') || readCookie('csrf_token') || cachedCsrfToken
}

function buildHeaders(method: string, extraHeaders?: HeadersInit, isFormData = false): Headers {
  const headers = new Headers(extraHeaders)
  if (!isFormData && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  if (cachedSessionToken && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${cachedSessionToken}`)
  }
  if (STATE_CHANGING_METHODS.has(method.toUpperCase())) {
    const csrf = getCsrfToken()
    if (csrf && !headers.has('X-CSRF-Token')) {
      headers.set('X-CSRF-Token', csrf)
    }
  }
  return headers
}

async function req<T>(path: string, init?: RequestInit): Promise<T> {
  const method = (init?.method || 'GET').toUpperCase()
  const isFormData = typeof FormData !== 'undefined' && init?.body instanceof FormData
  const headers = buildHeaders(method, init?.headers, isFormData)

  let res: Response
  try {
    res = await fetch(BASE + path, {
      ...init,
      method,
      credentials: 'include',
      headers,
    })
  } catch {
    throw new Error(
      'Cannot reach the backend server. Please ensure the backend is running (or wait 20–30s if the cloud server is waking up) and try again.',
    )
  }
  const text = await res.text()
  let data: any = null
  try {
    data = text ? JSON.parse(text) : null
  } catch {
    data = { error: { message: text } }
  }
  if (!res.ok) {
    const msg = data?.error?.message || data?.detail || `Request failed (${res.status})`
    throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg))
  }
  return data as T
}

export const api = {
  // System & health
  health: () => req<any>('/api/v1/health'),
  config: () => req<any>('/api/v1/config'),
  models: () => req<{ data: { models: any[]; prompt_profiles: any[] } }>('/api/v1/models'),
  testModelConnection: (payload: ModelConnectionTestPayload) =>
    req<{ data: ModelConnectionTestResult }>('/api/v1/system/models/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),

  // Analyses & Runs
  listAnalyses: (params?: { status?: string; source_type?: string }) => {
    const qs = new URLSearchParams()
    if (params?.status) qs.set('status', params.status)
    if (params?.source_type) qs.set('source_type', params.source_type)
    const q = qs.toString() ? `?${qs.toString()}` : ''
    return req<{ data: Analysis[]; meta: any }>(`/api/v1/analyses${q}`)
  },
  getAnalysis: (id: string) => req<{ data: Analysis }>(`/api/v1/analyses/${encodeURIComponent(id)}`),
  createAnalysis: (payload: any) =>
    req<{ data: Analysis }>('/api/v1/analyses', { method: 'POST', body: JSON.stringify(payload) }),
  redactionPreview: (raw_input: string) =>
    req<{ data: any }>('/api/v1/analyses/redaction-preview', {
      method: 'POST',
      body: JSON.stringify({ raw_input }),
    }),
  deleteAnalysis: (id: string) => req<any>(`/api/v1/analyses/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  runModel: (id: string, payload: any) =>
    req<{ data: ModelRun }>(`/api/v1/analyses/${encodeURIComponent(id)}/runs`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getRun: (id: string) => req<{ data: ModelRun }>(`/api/v1/runs/${encodeURIComponent(id)}`),
  reverifyRun: (id: string) => req<{ data: ModelRun }>(`/api/v1/runs/${encodeURIComponent(id)}/verify`, { method: 'POST' }),
  remediateRun: (analysisId: string, runId: string, payload?: RemediateRunPayload) =>
    req<{ data: RemediateRunResult }>(
      `/api/v1/analyses/${encodeURIComponent(analysisId)}/runs/${encodeURIComponent(runId)}/remediate`,
      { method: 'POST', body: JSON.stringify(payload || {}) },
    ),
  compareRuns: (analysisId: string, runA: string, runB: string) => {
    const qs = new URLSearchParams({ run_a: runA, run_b: runB })
    return req<{ data: RunComparisonResult }>(
      `/api/v1/analyses/${encodeURIComponent(analysisId)}/compare?${qs.toString()}`,
    )
  },
  exportRunUrl: (id: string, format: 'json' | 'csv' | 'markdown') =>
    `${BASE}/api/v1/runs/${encodeURIComponent(id)}/export?format=${format}`,

  // Findings & Review
  getFinding: (id: string) => req<{ data: Finding }>(`/api/v1/findings/${encodeURIComponent(id)}`),
  reviewFinding: (id: string, payload: any) =>
    req<any>(`/api/v1/findings/${encodeURIComponent(id)}/review`, {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  createRegressionCase: (findingId: string) =>
    req<{ data: { case_id: string; case_key: string; suite_id: string; suite_name: string } }>(
      `/api/v1/findings/${encodeURIComponent(findingId)}/regression-case`,
      { method: 'POST' },
    ),

  // Benchmarks
  listSuites: () => req<{ data: any[] }>('/api/v1/benchmarks/suites'),
  getSuite: (id: string) => req<{ data: any }>(`/api/v1/benchmarks/suites/${encodeURIComponent(id)}`),
  createSuite: (payload: any) =>
    req<{ data: any }>('/api/v1/benchmarks/suites', { method: 'POST', body: JSON.stringify(payload) }),
  importSuiteCases: (suiteId: string, cases: any[]) =>
    req<{ data: any }>(`/api/v1/benchmarks/suites/${encodeURIComponent(suiteId)}/cases/import`, {
      method: 'POST',
      body: JSON.stringify({ cases }),
    }),
  freezeSuite: (suiteId: string) =>
    req<{ data: any }>(`/api/v1/benchmarks/suites/${encodeURIComponent(suiteId)}/freeze`, { method: 'POST' }),
  runBenchmark: (payload: any) =>
    req<{ data: any }>('/api/v1/benchmarks/runs', { method: 'POST', body: JSON.stringify(payload) }),
  listBenchmarkRuns: () => req<{ data: any[] }>('/api/v1/benchmarks/runs'),
  getBenchmarkRun: (id: string) => req<{ data: any }>(`/api/v1/benchmarks/runs/${encodeURIComponent(id)}`),
  exportBenchmarkUrl: (id: string, format: 'json' | 'csv' | 'markdown') =>
    `${BASE}/api/v1/benchmarks/runs/${encodeURIComponent(id)}/export?format=${format}`,

  // Adversarial Stress-Testing
  runAdversaryStressTest: (payload: AdversaryStressTestPayload) =>
    req<{ data: any }>('/api/v1/adversary/stress-test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  getAdversaryPresets: () =>
    req<{ data: AdversaryPreset[] | { presets: AdversaryPreset[] } }>('/api/v1/adversary/presets'),

  // Datasets
  listDatasets: () => req<{ data: DatasetSummary[] }>('/api/v1/datasets'),
  inspectDataset: (id: string) => req<{ data: DatasetDetail }>(`/api/v1/datasets/${encodeURIComponent(id)}`),
  importBlindDataset: (payload?: { dataset_id?: string; limit?: number; name?: string }) =>
    req<{ data: any }>('/api/v1/datasets/blind/import', {
      method: 'POST',
      body: JSON.stringify(payload || {}),
    }),

  // Jobs
  getJob: (jobId: string) => req<{ data: JobStatus }>(`/api/v1/jobs/${encodeURIComponent(jobId)}`),
  cancelJob: (jobId: string) =>
    req<{ data: { id: string; status: string; cancelled: boolean } }>(
      `/api/v1/jobs/${encodeURIComponent(jobId)}/cancel`,
      { method: 'POST' },
    ),

  // References (MITRE ATT&CK / ATLAS)
  listAttackSnapshots: () => req<{ data: any[] }>('/api/v1/references/attack'),
  activateAttackSnapshot: (id: string) =>
    req<{ data: any }>(`/api/v1/references/attack/${encodeURIComponent(id)}/activate`, { method: 'POST' }),
  importAttackSnapshot: (payload: AttackImportPayload) =>
    req<{ data: any }>('/api/v1/references/attack/import', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  searchAttackTechniques: (q: string, snapshotId?: string) => {
    const qs = new URLSearchParams({ q })
    if (snapshotId) qs.set('snapshot_id', snapshotId)
    return req<{ data: AttackTechniqueHit[] }>(`/api/v1/references/attack/search?${qs.toString()}`)
  },

  // Auth (new + backwards-compatible aliases)
  authStatus: () => req<{ data: AuthStatusResponse }>('/api/v1/auth/me'),
  login: async (username: string, password: string) => {
    const res = await req<{ data: { user: AuthUser; csrf_token?: string; session_token?: string } }>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email: username, password }),
    })
    if (res?.data?.csrf_token) {
      cachedCsrfToken = res.data.csrf_token
      if (typeof sessionStorage !== 'undefined') sessionStorage.setItem('socproof_csrf_tok', res.data.csrf_token)
    }
    if (res?.data?.session_token) {
      cachedSessionToken = res.data.session_token
      if (typeof sessionStorage !== 'undefined') sessionStorage.setItem('socproof_session_tok', res.data.session_token)
    }
    return res
  },
  register: async (email: string, displayName: string, password: string) => {
    const res = await req<{ data: { user: AuthUser; csrf_token?: string } }>('/api/v1/auth/register', {
      method: 'POST',
      body: JSON.stringify({ email, display_name: displayName, password }),
    })
    if (res?.data?.csrf_token) {
      cachedCsrfToken = res.data.csrf_token
    }
    return res
  },
  logout: async () => {
    try {
      return await req<{ data: { logged_out: boolean } }>('/api/v1/auth/logout', { method: 'POST' })
    } finally {
      cachedCsrfToken = null
      cachedSessionToken = null
      if (typeof sessionStorage !== 'undefined') {
        sessionStorage.removeItem('socproof_csrf_tok')
        sessionStorage.removeItem('socproof_session_tok')
      }
    }
  },
  authMe: () => req<{ data: AuthStatusResponse }>('/api/v1/auth/me'),
  authLogin: async (email: string, password: string) => {
    const res = await req<{ data: { user: AuthUser; csrf_token?: string } }>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    })
    if (res?.data?.csrf_token) {
      cachedCsrfToken = res.data.csrf_token
    }
    return res
  },
  authLogout: async () => {
    try {
      return await req<{ data: { logged_out: boolean } }>('/api/v1/auth/logout', { method: 'POST' })
    } finally {
      cachedCsrfToken = null
    }
  },

  async importAnalysis(file: File, title: string, notes: string, language = 'en') {
    const fd = new FormData()
    fd.append('file', file)
    fd.append('title', title)
    fd.append('notes', notes)
    fd.append('language', language)
    const headers = buildHeaders('POST', undefined, true)
    const res = await fetch(BASE + '/api/v1/analyses/import', {
      method: 'POST',
      credentials: 'include',
      headers,
      body: fd,
    })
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
  const norm = (status || '').toLowerCase()
  switch (norm) {
    case 'supported':
    case 'verified':
    case 'completed':
    case 'ok':
    case 'ready':
    case 'succeeded':
    case 'pass':
      return 'good'
    case 'unsupported':
    case 'contradicted':
    case 'failed':
    case 'schema_invalid':
    case 'fail':
      return 'bad'
    case 'not_assessable':
    case 'out_of_scope':
    case 'unverifiable':
    case 'running':
    case 'queued':
    case 'warn':
    case 'partial':
      return 'warn'
    default:
      return 'neutral'
  }
}
