import type {
  AIExplanationFeedbackResponse,
  AIExplanationResponse,
  AIFixPatchResponse,
  AIJobRead,
  AppSettingsRead,
  AppSettingsUpdate,
  AttackChainResponse,
  AuthProfileCreate,
  AuthProfileRead,
  AuthProfileTestRequest,
  AuthProfileTestResponse,
  AuthProfileUpdate,
  CheckMetadata,
  CheckResultRead,
  EndpointRead,
  EndpointUpdate,
  EvidenceCreate,
  EvidenceRead,
  FindingDetailRead,
  FindingRead,
  FindingStatus,
  HealthDetailsResponse,
  HealthResponse,
  HttpLogRead,
  HttpResponseSummary,
  IntelligenceOverviewResponse,
  ProjectCreate,
  ProjectRead,
  ProjectUpdate,
  PurgeTargetScansRequest,
  PurgeTargetScansResponse,
  RepeaterRequest,
  ReplayRequest,
  ReportGenerateRequest,
  ReportRead,
  ScanCompareResponse,
  ScanCreate,
  ScanRead,
  Severity,
  TargetApkDiscoverResponse,
  TargetAuthorizeRequest,
  TargetCreate,
  TargetDiscoverRequest,
  TargetDiscoverResponse,
  TargetGraphQLImportRequest,
  TargetImportResponse,
  TargetRead,
  TargetScorecardResponse,
  TargetTrendPoint,
  TargetUpdate,
} from './types'

export const API_BASE_URL =
  (import.meta.env.VITE_API_URL as string | undefined) ?? 'http://localhost:8000'

export class ApiError extends Error {
  status: number
  detail: string
  requestId: string | null

  constructor(status: number, detail: string, requestId: string | null = null) {
    super(detail)
    this.name = 'ApiError'
    this.status = status
    this.detail = detail
    this.requestId = requestId
  }
}

interface RequestOptions extends RequestInit {
  timeoutMs?: number
}

const DEFAULT_TIMEOUT_MS = 30_000
const LONG_TIMEOUT_MS = 150_000

async function request<T>(path: string, init?: RequestOptions): Promise<T> {
  const { timeoutMs = DEFAULT_TIMEOUT_MS, signal: externalSignal, ...fetchInit } = init ?? {}
  const headers = new Headers(fetchInit.headers)
  if (fetchInit.body && !(fetchInit.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }

  const controller = new AbortController()
  const onExternalAbort = () => controller.abort(externalSignal?.reason)
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason)
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true })
    }
  }

  const timer = globalThis.setTimeout(() => controller.abort('timeout'), timeoutMs)

  let response: Response
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...fetchInit,
      headers,
      signal: controller.signal,
    })
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new ApiError(408, 'Request timed out. The server took too long to respond.')
    }
    if (controller.signal.aborted && controller.signal.reason === 'timeout') {
      throw new ApiError(408, 'Request timed out. The server took too long to respond.')
    }
    if (err instanceof TypeError) {
      throw new ApiError(
        0,
        `Cannot reach Marma backend at ${API_BASE_URL}. Verify the backend server is running.`,
      )
    }
    throw new ApiError(0, err instanceof Error ? err.message : 'Unexpected network error')
  } finally {
    globalThis.clearTimeout(timer)
    externalSignal?.removeEventListener('abort', onExternalAbort)
  }

  const requestId = response.headers.get('X-Request-ID')

  if (!response.ok) {
    let detail = `HTTP ${response.status}${response.statusText ? ` ${response.statusText}` : ''}`
    try {
      const data = (await response.json()) as { detail?: unknown }
      if (typeof data.detail === 'string' && data.detail.trim()) {
        detail = data.detail
      } else if (data.detail !== undefined) {
        detail = JSON.stringify(data.detail)
      }
    } catch {
      // Keep fallback status text for non-JSON error responses.
    }
    throw new ApiError(response.status, detail, requestId)
  }

  if (response.status === 204) {
    return undefined as T
  }
  try {
    return (await response.json()) as T
  } catch {
    throw new ApiError(502, 'Invalid JSON response received from backend.', requestId)
  }
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') {
      qs.set(k, String(v))
    }
  }
  const encoded = qs.toString()
  return encoded ? `?${encoded}` : ''
}

export const api = {
  health: () => request<HealthResponse>('/health', { timeoutMs: 5_000 }),
  healthDetails: () => request<HealthDetailsResponse>('/health/details', { timeoutMs: 5_000 }),

  // Projects
  listProjects: () => request<ProjectRead[]>('/api/v1/projects'),
  createProject: (body: ProjectCreate) =>
    request<ProjectRead>('/api/v1/projects', { method: 'POST', body: JSON.stringify(body) }),
  getProject: (id: string) => request<ProjectRead>(`/api/v1/projects/${id}`),
  updateProject: (id: string, body: ProjectUpdate) =>
    request<ProjectRead>(`/api/v1/projects/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteProject: (id: string) => request<void>(`/api/v1/projects/${id}`, { method: 'DELETE' }),

  // Targets
  listTargets: (projectId?: string) =>
    request<TargetRead[]>(`/api/v1/targets${buildQuery({ project_id: projectId })}`),
  createTarget: (body: TargetCreate) =>
    request<TargetRead>('/api/v1/targets', { method: 'POST', body: JSON.stringify(body) }),
  getTarget: (id: string) => request<TargetRead>(`/api/v1/targets/${id}`),
  updateTarget: (id: string, body: TargetUpdate) =>
    request<TargetRead>(`/api/v1/targets/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteTarget: (id: string) => request<void>(`/api/v1/targets/${id}`, { method: 'DELETE' }),
  authorizeTarget: (id: string, body: TargetAuthorizeRequest) =>
    request<TargetRead>(`/api/v1/targets/${id}/authorize`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  importTargetFile: (id: string, file: File) => {
    const form = new FormData()
    form.append('file', file)
    return request<TargetImportResponse>(`/api/v1/targets/${id}/import`, {
      method: 'POST',
      body: form,
    })
  },
  importTargetContent: (id: string, content: string, filenameHint?: string) =>
    request<TargetImportResponse>(`/api/v1/targets/${id}/import`, {
      method: 'POST',
      body: JSON.stringify({ content, filename_hint: filenameHint ?? null }),
    }),
  importTargetGraphQL: (id: string, body: TargetGraphQLImportRequest) =>
    request<TargetImportResponse>(`/api/v1/targets/${id}/import-graphql`, {
      method: 'POST',
      body: JSON.stringify(body),
      timeoutMs: LONG_TIMEOUT_MS,
    }),
  discoverTarget: (id: string, body: TargetDiscoverRequest) =>
    request<TargetDiscoverResponse>(`/api/v1/targets/${id}/discover`, {
      method: 'POST',
      body: JSON.stringify(body),
      timeoutMs: LONG_TIMEOUT_MS,
    }),
  discoverTargetApk: (id: string, file: File) => {
    const form = new FormData()
    form.append('file', file)
    return request<TargetApkDiscoverResponse>(`/api/v1/targets/${id}/discover/apk`, {
      method: 'POST',
      body: form,
      timeoutMs: LONG_TIMEOUT_MS,
    })
  },
  confirmTargetApkEndpoints: (
    id: string,
    endpoints: Array<{ method: string; path: string; summary?: string | null }>,
  ) =>
    request<TargetImportResponse>(`/api/v1/targets/${id}/discover/apk/confirm`, {
      method: 'POST',
      body: JSON.stringify({ endpoints }),
    }),
  getTargetTrend: (id: string) => request<TargetTrendPoint[]>(`/api/v1/targets/${id}/trend`),
  getTargetScorecard: (id: string) =>
    request<TargetScorecardResponse>(`/api/v1/targets/${id}/scorecard`),
  getTargetIntelligence: (id: string) =>
    request<IntelligenceOverviewResponse>(`/api/v1/targets/${id}/intelligence`),
  getIntelligenceOverview: (projectId?: string) =>
    request<IntelligenceOverviewResponse>(
      `/api/v1/intelligence/overview${buildQuery({ project_id: projectId })}`,
    ),

  // Auth profiles
  listAuthProfiles: (targetId: string) =>
    request<AuthProfileRead[]>(`/api/v1/targets/${targetId}/auth-profiles`),
  createAuthProfile: (targetId: string, body: AuthProfileCreate) =>
    request<AuthProfileRead>(`/api/v1/targets/${targetId}/auth-profiles`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getAuthProfile: (id: string) => request<AuthProfileRead>(`/api/v1/auth-profiles/${id}`),
  updateAuthProfile: (id: string, body: AuthProfileUpdate) =>
    request<AuthProfileRead>(`/api/v1/auth-profiles/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),
  deleteAuthProfile: (id: string) =>
    request<void>(`/api/v1/auth-profiles/${id}`, { method: 'DELETE' }),
  testAuthProfile: (id: string, body?: AuthProfileTestRequest) =>
    request<AuthProfileTestResponse>(`/api/v1/auth-profiles/${id}/test`, {
      method: 'POST',
      body: JSON.stringify(body ?? {}),
    }),

  // Endpoints
  listEndpoints: (filters?: {
    target_id?: string
    method?: string
    requires_auth?: boolean
    safe_to_mutate?: boolean
  }) => request<EndpointRead[]>(`/api/v1/endpoints${buildQuery(filters ?? {})}`),
  updateEndpoint: (id: string, body: EndpointUpdate) =>
    request<EndpointRead>(`/api/v1/endpoints/${id}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),
  setEndpointSafeToMutate: (id: string, safeToMutate: boolean) =>
    request<EndpointRead>(`/api/v1/endpoints/${id}/safe-to-mutate`, {
      method: 'PATCH',
      body: JSON.stringify({ safe_to_mutate: safeToMutate }),
    }),

  // Checks
  listChecks: () => request<CheckMetadata[]>('/api/v1/checks'),

  // Scans
  listScans: (targetId?: string) =>
    request<ScanRead[]>(`/api/v1/scans${buildQuery({ target_id: targetId })}`),
  createScan: (body: ScanCreate) =>
    request<ScanRead>('/api/v1/scans', { method: 'POST', body: JSON.stringify(body) }),
  getScan: (id: string) => request<ScanRead>(`/api/v1/scans/${id}`),
  cancelScan: (id: string) => request<ScanRead>(`/api/v1/scans/${id}/cancel`, { method: 'POST' }),
  compareScans: (a: string, b: string) =>
    request<ScanCompareResponse>(`/api/v1/scans/compare${buildQuery({ a, b })}`),
  listScanHttpLog: (id: string, limit = 500, offset = 0) =>
    request<HttpLogRead[]>(`/api/v1/scans/${id}/http-log${buildQuery({ limit, offset })}`),
  listScanCheckResults: (id: string) =>
    request<CheckResultRead[]>(`/api/v1/scans/${id}/check-results`),
  getScanAttackChains: (id: string) =>
    request<AttackChainResponse>(`/api/v1/scans/${id}/attack-chains`),
  scanEventsUrl: (id: string) => `${API_BASE_URL}/api/v1/scans/${id}/events`,

  // Findings
  listFindings: (filters?: {
    scan_id?: string
    severity?: Severity
    status?: FindingStatus
    check_id?: string
    limit?: number
    offset?: number
  }) => request<FindingRead[]>(`/api/v1/findings${buildQuery(filters ?? {})}`),
  getFinding: (id: string) => request<FindingDetailRead>(`/api/v1/findings/${id}`),
  updateFindingStatus: (id: string, status: FindingStatus) =>
    request<FindingRead>(`/api/v1/findings/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  addFindingEvidence: (id: string, body: EvidenceCreate) =>
    request<EvidenceRead>(`/api/v1/findings/${id}/evidence`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  explainFinding: (id: string) =>
    request<AIExplanationResponse>(`/api/v1/findings/${id}/explain`, {
      method: 'POST',
      timeoutMs: LONG_TIMEOUT_MS,
    }),
  startExplainJob: (id: string) =>
    request<AIJobRead<AIExplanationResponse>>(`/api/v1/findings/${id}/explain/jobs`, {
      method: 'POST',
      timeoutMs: 15_000,
    }),
  getExplainJob: (id: string, jobId: string) =>
    request<AIJobRead<AIExplanationResponse>>(`/api/v1/findings/${id}/explain/jobs/${jobId}`, {
      timeoutMs: 15_000,
    }),
  submitExplainFeedback: (id: string, helpful: boolean) =>
    request<AIExplanationFeedbackResponse>(`/api/v1/findings/${id}/explain/feedback`, {
      method: 'POST',
      body: JSON.stringify({ helpful }),
    }),
  generateFindingFix: (id: string) =>
    request<AIFixPatchResponse>(`/api/v1/findings/${id}/generate-fix`, {
      method: 'POST',
      timeoutMs: LONG_TIMEOUT_MS,
    }),
  startFixPatchJob: (id: string) =>
    request<AIJobRead<AIFixPatchResponse>>(`/api/v1/findings/${id}/generate-fix/jobs`, {
      method: 'POST',
      timeoutMs: 15_000,
    }),
  getFixPatchJob: (id: string, jobId: string) =>
    request<AIJobRead<AIFixPatchResponse>>(`/api/v1/findings/${id}/generate-fix/jobs/${jobId}`, {
      timeoutMs: 15_000,
    }),
  getFindingFix: (id: string) => request<AIFixPatchResponse>(`/api/v1/findings/${id}/generate-fix`),
  findingFixPatchUrl: (id: string) => `${API_BASE_URL}/api/v1/findings/${id}/fix.patch`,

  // Replay & Repeater
  replayHttpLog: (logId: string, body?: ReplayRequest) =>
    request<HttpResponseSummary>(`/api/v1/http-log/${logId}/replay`, {
      method: 'POST',
      body: JSON.stringify(body ?? {}),
    }),
  sendRepeaterRequest: (body: RepeaterRequest) =>
    request<HttpResponseSummary>('/api/v1/repeater/send', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  // Reports & Markdown export
  listReports: (scanId?: string) =>
    request<ReportRead[]>(`/api/v1/reports${buildQuery({ scan_id: scanId })}`),
  generateReport: (body: ReportGenerateRequest) =>
    request<ReportRead>('/api/v1/reports/generate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  reportDownloadUrl: (reportId: string, inline = false) =>
    `${API_BASE_URL}/api/v1/reports/${reportId}/download${buildQuery({ inline })}`,
  findingMarkdownUrl: (findingId: string, redact = true) =>
    `${API_BASE_URL}/api/v1/findings/${findingId}/markdown${buildQuery({ redact })}`,

  // Settings & data purge
  getSettings: () => request<AppSettingsRead>('/api/v1/settings'),
  updateSettings: (body: AppSettingsUpdate) =>
    request<AppSettingsRead>('/api/v1/settings', {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),
  purgeTargetScans: (body: PurgeTargetScansRequest) =>
    request<PurgeTargetScansResponse>('/api/v1/settings/purge-scans', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
}

export async function fetchHealth(): Promise<HealthResponse> {
  return api.health()
}
