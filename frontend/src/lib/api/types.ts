/**
 * TypeScript types matching Marma's FastAPI OpenAPI schema (/openapi.json).
 */

export type SpecSource = 'file' | 'url' | 'none'
export type AuthType = 'bearer' | 'jwt' | 'api_key' | 'basic' | 'custom_header' | 'none'
export type RoleHint = 'user' | 'admin' | 'none'
export type EndpointSource = 'spec' | 'manual' | 'har' | 'postman' | 'discovered'
export type ScanStatus = 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'
export type CheckResultStatus = 'passed' | 'finding' | 'skipped' | 'failed'
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'
export type Confidence = 'high' | 'medium' | 'low'
export type FindingStatus = 'open' | 'fixed' | 'accepted' | 'false_positive'
export type ReportFormat = 'html' | 'pdf' | 'json' | 'sarif'

export interface ReportGenerateRequest {
  scan_id: string
  format: ReportFormat
  redact?: boolean
  include_compliance?: boolean
}

export interface ReportRead {
  id: string
  scan_id: string
  format: ReportFormat
  file_path: string
  created_at: string
}

export interface AppSettingsRead {
  default_rate_limit_rps: number
  theme: 'dark' | 'light'
}

export interface AppSettingsUpdate {
  default_rate_limit_rps?: number
  theme?: 'dark' | 'light'
}

export interface PurgeTargetScansRequest {
  target_id: string
  confirm_target_name: string
}

export interface PurgeTargetScansResponse {
  target_id: string
  target_name: string
  scans_deleted: number
}

export interface HealthResponse {
  status: string
}

export interface HealthDetailsResponse {
  status: 'ok' | 'degraded' | 'unhealthy'
  backend: { status: string }
  database: { status: string; detail?: string | null }
  ai_service: {
    status: string
    provider: string
    optional: boolean
    detail?: string | null
  }
}

export interface ProjectCreate {
  name: string
  description?: string | null
}

export interface ProjectUpdate {
  name?: string | null
  description?: string | null
}

export interface ProjectRead {
  id: string
  name: string
  description: string | null
  created_at: string
  updated_at: string
}

export interface TargetCreate {
  project_id: string
  name: string
  base_url: string
  allowed_hosts?: string[]
  spec_source?: SpecSource
}

export interface TargetUpdate {
  name?: string | null
  base_url?: string | null
  allowed_hosts?: string[] | null
  spec_source?: SpecSource | null
  tech_stack?: string | null
}

export interface TargetRead {
  id: string
  project_id: string
  name: string
  base_url: string
  spec_source: SpecSource
  authorized_confirmed: boolean
  authorized_at: string | null
  allowed_hosts: string[]
  tech_stack?: string | null
  created_at: string
  updated_at: string
}

export interface TargetAuthorizeRequest {
  confirm: boolean
}

export interface TargetImportResponse {
  target_id: string
  format: string
  servers: string[]
  endpoints_parsed: number
  endpoints_created: number
  warnings: string[]
}

export interface TargetTrendPoint {
  scan_id: string
  status: ScanStatus
  created_at: string
  critical: number
  high: number
  medium: number
  low: number
  info: number
  total: number
  score?: number | null
  grade?: string | null
}

export interface TargetGraphQLImportRequest {
  url: string
  auth_profile_id?: string | null
  headers?: Record<string, string>
}

export interface TargetDiscoverRequest {
  active: boolean
  confirm_active?: boolean
  max_depth?: number
  max_pages?: number
}

export interface TargetDiscoverResponse {
  target_id: string
  active: boolean
  endpoints_discovered: number
  endpoints_created: number
  sources: Record<string, number>
  skipped_modules: string[]
  warnings: string[]
}

export interface ApkCandidateEndpoint {
  method: string
  path: string
  source: string
  summary?: string | null
}

export interface ApkSecretFinding {
  kind: string
  masked_preview: string
  location: string
  severity: string
}

export interface TargetApkDiscoverResponse {
  target_id: string
  package_name: string | null
  permissions: string[]
  exported_components: string[]
  cleartext_traffic_permitted: boolean | null
  candidate_base_urls: string[]
  candidate_endpoints: ApkCandidateEndpoint[]
  secret_findings: ApkSecretFinding[]
  warnings: string[]
}

export interface TargetScorecardResponse {
  target_id: string
  scan_id: string
  score: number
  grade: 'A' | 'B' | 'C' | 'D' | 'F'
  open_findings: number
  severity_breakdown: {
    critical: number
    high: number
    medium: number
    low: number
  }
  deductions: {
    critical: number
    high: number
    medium: number
    low: number
    total: number
  }
  grade_cap: {
    applied: boolean
    reason: string | null
    maximum_grade: string | null
  }
  calculated_at: string
}

export interface AuthProfileCreate {
  label: string
  type?: AuthType
  header_name?: string | null
  secret?: string | null
  role_hint?: RoleHint
  extra?: Record<string, unknown>
}

export interface AuthProfileUpdate {
  label?: string | null
  type?: AuthType | null
  header_name?: string | null
  secret?: string | null
  role_hint?: RoleHint | null
  extra?: Record<string, unknown> | null
}

export interface AuthProfileRead {
  id: string
  target_id: string
  label: string
  type: AuthType
  header_name: string | null
  role_hint: RoleHint
  extra: Record<string, unknown>
  has_secret: boolean
  secret_hint: string | null
  created_at: string
  updated_at: string
}

export interface AuthProfileTestRequest {
  url?: string | null
}

export interface AuthProfileTestResponse {
  profile_id: string
  url: string
  status_code: number | null
  response_time_ms: number | null
  authenticated_likely: boolean
  error: string | null
}

export interface EndpointRead {
  id: string
  target_id: string
  method: string
  path: string
  summary: string | null
  params: Record<string, unknown> | unknown[]
  request_schema: Record<string, unknown> | null
  requires_auth: boolean
  source: EndpointSource
  is_shadow: boolean
  safe_to_mutate: boolean
  protocol?: string
  created_at: string
  updated_at: string
}

export interface EndpointUpdate {
  summary?: string | null
  params?: Record<string, unknown> | unknown[] | null
  request_schema?: Record<string, unknown> | null
  requires_auth?: boolean | null
  is_shadow?: boolean | null
  safe_to_mutate?: boolean | null
}

export interface CheckMetadata {
  id: string
  name: string
  owasp: string
  description: string
  intrusive: boolean
  requires: string[]
}

export interface ScanCreate {
  target_id: string
  checks?: string[] | null
  auth_profile_ids?: string[] | null
  include_intrusive?: boolean
  rate_limit_rps?: number
  delay_ms?: number
  timeout_s?: number
  max_requests?: number | null
  rate_limit_burst?: number | null
  bola_sample_ids?: Record<string, string[]> | string[] | null
}

export interface ScanRead {
  id: string
  target_id: string
  status: ScanStatus
  config: Record<string, unknown>
  started_at: string | null
  finished_at: string | null
  totals: Record<string, number>
  created_at: string
  updated_at: string
}

export interface CompareFindingItem {
  id: string
  check_id: string
  title: string
  severity: Severity
  confidence: Confidence
  status: FindingStatus
  fingerprint: string
  owasp_category: string | null
}

export interface ScanCompareResponse {
  scan_a_id: string
  scan_b_id: string
  target_id: string
  new: CompareFindingItem[]
  fixed: CompareFindingItem[]
  still_open: CompareFindingItem[]
  counts: Record<string, number>
}

export interface EvidenceRead {
  id: string
  finding_id: string
  request_method: string
  request_url: string
  request_headers: Record<string, string>
  request_body: string | null
  response_status: number | null
  response_headers: Record<string, string>
  response_body: string | null
  response_time_ms: number | null
  note: string | null
  created_at: string
}

export interface FindingRead {
  id: string
  scan_id: string
  check_result_id: string | null
  check_id: string
  title: string
  severity: Severity
  confidence: Confidence
  owasp_category: string | null
  cwe: string | null
  description: string
  impact: string | null
  remediation: string | null
  status: FindingStatus
  fingerprint: string
  compliance_notes?: string[]
  created_at: string
  updated_at: string
}

export interface AIExplanationSchema {
  in_one_sentence?: string
  why_it_matters?: string
  how_it_works?: string
  fix_steps?: string[]
  after_fixing_check?: string
  code_fix: string | null
  references: string[]
  // Legacy cached fields:
  summary?: string
  attacker_motivation?: string | null
  impact?: string
  remediation_steps?: string[]
  verification_note?: string | null
}

export interface AIExplanationResponse {
  status: string
  cached: boolean
  provider: string | null
  model: string | null
  explanation: AIExplanationSchema | null
  message: string | null
  helpful: boolean | null
}

export interface AIExplanationFeedbackResponse {
  finding_id: string
  helpful: boolean
}

export interface VerificationResult {
  status: 'passed' | 'not_verified' | 'verification_not_available_for_this_check_type' | string
  check_id: string
  detail: string
}

export interface AIFixPatchResponse {
  status: string
  cached: boolean
  provider: string | null
  model: string | null
  diff: string | null
  framework_guess: string | null
  explanation_note: string | null
  fix_category?: 'infra_config' | 'application_logic' | string | null
  patch_label?: string | null
  verification: VerificationResult | null
  message: string | null
}

export interface AIJobRead<T = AIExplanationResponse | AIFixPatchResponse> {
  job_id: string
  finding_id: string
  kind: 'explain' | 'fix'
  status: 'queued' | 'running' | 'completed' | 'failed'
  stage: string
  result: T | null
  error: string | null
}

export interface FindingDetailRead extends FindingRead {
  evidence: EvidenceRead[]
  ai_explanation?: {
    status: string
    provider: string | null
    model: string | null
    explanation: AIExplanationSchema | null
    message: string | null
  } | null
  ai_explanation_helpful?: boolean | null
  ai_fix_patch?: {
    status: string
    provider: string | null
    model: string | null
    diff: string | null
    framework_guess: string | null
    explanation_note: string | null
    fix_category?: 'infra_config' | 'application_logic' | string | null
    patch_label?: string | null
    verification: VerificationResult | null
    message: string | null
  } | null
}

export interface ReplayRequest {
  method?: string | null
  url?: string | null
  headers?: Record<string, string> | null
  body?: string | null
  auth_profile_id?: string | null
}

export interface RepeaterRequest {
  target_id?: string | null
  scan_id?: string | null
  method?: string
  url: string
  headers?: Record<string, string>
  body?: string | null
  auth_profile_id?: string | null
}

export interface EvidenceCreate {
  request_method: string
  request_url: string
  request_headers: Record<string, string>
  request_body?: string | null
  response_status?: number | null
  response_headers: Record<string, string>
  response_body?: string | null
  response_time_ms?: number | null
  note?: string | null
}

export interface HttpLogRead {
  id: string
  scan_id: string
  auth_profile_id: string | null
  request_method: string
  request_url: string
  request_headers: Record<string, string>
  request_body: string | null
  response_status: number | null
  response_headers: Record<string, string>
  response_body: string | null
  response_time_ms: number | null
  error: string | null
  created_at: string
}

export interface CheckResultRead {
  id: string
  scan_id: string
  check_id: string
  endpoint_id: string | null
  status: CheckResultStatus
  skip_reason: string | null
  error_message: string | null
  duration_ms: number | null
  created_at: string
}

export interface AttackChainNode {
  id: string
  finding_id: string
  check_id: string
  title: string
  severity: Severity
  status: FindingStatus
  method: string | null
  path: string | null
  owasp_category: string | null
}

export interface AttackChainEdge {
  id: string
  source: string
  target: string
  rule_id: string
  reason: string
}

export interface AttackChainResponse {
  scan_id: string
  nodes: AttackChainNode[]
  edges: AttackChainEdge[]
}

export interface HttpResponseSummary {
  log_id: string | null
  request_method: string
  request_url: string
  request_headers: Record<string, string>
  request_body: string | null
  response_status: number | null
  response_headers: Record<string, string>
  response_body: string | null
  response_time_ms: number | null
  error: string | null
}

export interface OwaspCoverageItem {
  category: string
  name: string
  status: 'vulnerable' | 'passed' | 'skipped'
  label: string
  open_findings: number
  total_findings: number
  passed_checks: number
  skipped_checks: number
  highest_severity: Severity | null
}

export interface CweDistributionItem {
  cwe: string
  count: number
  open_count: number
  severity_breakdown: Record<string, number>
  status_breakdown: Record<string, number>
}

export interface EndpointRiskItem {
  endpoint: string
  open_findings: number
  total_findings: number
  risk_score: number
  highest_severity: Severity | null
  severity_breakdown: Record<string, number>
}

export interface RemediationProgress {
  open: number
  fixed: number
  accepted: number
  false_positive: number
  total: number
  remediation_pct: number
}

export interface CheckCoverage {
  passed: number
  finding: number
  skipped: number
  failed: number
}

export interface IntelligenceOverviewResponse {
  scope: 'workspace' | 'project' | 'target'
  project_id: string | null
  target_id: string | null
  latest_scan_id: string | null
  assessed_targets: number
  assessed: boolean
  score: number | null
  grade: string
  open_findings: number
  severity_breakdown: Record<string, number>
  status_breakdown: Record<string, number>
  check_coverage: CheckCoverage
  remediation_progress: RemediationProgress
  owasp_coverage: OwaspCoverageItem[]
  cwe_distribution: CweDistributionItem[]
  endpoint_risk: EndpointRiskItem[]
  last_assessed_at: string | null
  calculated_at: string
}
