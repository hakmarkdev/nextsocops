export type MemberRole = 'analyst' | 'reader';
export type Priority = 'low' | 'medium' | 'high' | 'critical';
export type CaseStatus = 'open' | 'closed';
export type ConfidenceLevel = 'low' | 'medium' | 'high';
export type HandoffState = 'awaiting_acknowledgment' | 'acknowledged' | 'recipient_changed';

export interface SessionInfo {
  member_id: string;
  team_id: string;
  display_name: string;
  role: MemberRole;
  csrf_token: string;
}

export interface MemberSummary {
  id: string;
  display_name: string;
  role: MemberRole;
  active: boolean;
}

export interface CaseListItem {
  id: string;
  title: string;
  priority: Priority;
  status: CaseStatus;
  created_by: string;
  current_assignee_id: string | null;
  current_assignee_name: string | null;
  latest_revision: number | null;
  handoff_state: HandoffState | null;
  created_at: string;
  updated_at: string;
}

export interface ListCasesResponse {
  items: CaseListItem[];
  next_cursor: string | null;
}

export interface FindingView {
  id: string;
  source_label: string;
  observed_at: string;
  summary: string;
  source_reference: string | null;
  cve_id: string | null;
  created_by: string;
  created_at: string;
}

export interface CaseEventView {
  id: string;
  actor_id: string;
  actor_name: string;
  revision: number | null;
  event_type: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface CaseDetailResponse {
  id: string;
  title: string;
  priority: Priority;
  status: CaseStatus;
  created_by: string;
  current_assignee_id: string | null;
  current_assignee_name: string | null;
  created_at: string;
  updated_at: string;
  findings: FindingView[];
  events: CaseEventView[];
  team_members: MemberSummary[];
}

export interface HandoffCitationView {
  finding_id: string;
  observation: string;
  available: boolean;
  source_label: string | null;
  summary: string | null;
  source_reference: string | null;
  cve_id: string | null;
}

export interface HandoffRevisionView {
  case_id: string;
  revision: number;
  request_id: string;
  author_id: string;
  author_name: string;
  recipient_id: string;
  recipient_name: string;
  published_at: string;
  assessment: string;
  confidence_level: ConfidenceLevel;
  confidence_rationale: string;
  next_action: string;
  open_questions: string[];
  citations: HandoffCitationView[];
  acknowledged_by: string | null;
  acknowledged_by_name: string | null;
  acknowledged_at: string | null;
  state: HandoffState;
}

export interface HandoffHistoryResponse {
  items: HandoffRevisionView[];
  next_before_revision: number | null;
}

export interface AcknowledgmentResponse {
  case_id: string;
  revision: number;
  acknowledged_by: string;
  acknowledged_at: string;
}

export interface PublishHandoffPayload {
  request_id: string;
  expected_revision: number;
  recipient_id: string;
  assessment: string;
  confidence_level: ConfidenceLevel;
  confidence_rationale: string;
  next_action: string;
  open_questions: string[];
  citations: { finding_id: string; observation: string }[];
}

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;
  readonly detail?: string;

  constructor(status: number, code: string, detail?: string) {
    super(detail ? `${code}: ${detail}` : code);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
    this.detail = detail;
  }
}

export function isAbortError(err: unknown): boolean {
  return (
    (err instanceof DOMException && err.name === 'AbortError') ||
    (typeof err === 'object' && err !== null && 'name' in err && (err as { name?: string }).name === 'AbortError')
  );
}

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function isValidUuid(raw: string | null | undefined): boolean {
  if (!raw) return false;
  return UUID_PATTERN.test(raw);
}

export function mintRequestId(): string {
  return crypto.randomUUID();
}

export function isSafeHttpsUrl(raw: string | null | undefined): boolean {
  if (!raw) return false;
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

let cachedCsrfToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setCsrfToken(token: string | null): void {
  cachedCsrfToken = token;
}

export function getCsrfToken(): string | null {
  return cachedCsrfToken;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

export interface RequestOptions {
  fetchImpl?: typeof fetch;
  signal?: AbortSignal;
}

function resolveRequestOptions(arg?: typeof fetch | RequestOptions): RequestOptions {
  if (typeof arg === 'function') {
    return { fetchImpl: arg };
  }
  return arg ?? {};
}

async function apiRequest<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
    body?: unknown;
    csrfToken?: string | null;
    fetchImpl?: typeof fetch;
    signal?: AbortSignal;
  } = {}
): Promise<T> {
  const method = options.method ?? 'GET';
  const fetchFn = options.fetchImpl ?? fetch;
  const headers: Record<string, string> = {
    Accept: 'application/json'
  };

  if (options.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  if (method !== 'GET') {
    const csrf = options.csrfToken ?? cachedCsrfToken;
    if (csrf) {
      headers['X-CSRF-Token'] = csrf;
    }
  }

  const res = await fetchFn(path, {
    method,
    credentials: 'same-origin',
    headers,
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    signal: options.signal
  });

  if (!res.ok) {
    let code = `http_${res.status}`;
    let detail: string | undefined;
    try {
      const errBody = (await res.json()) as { error?: string; detail?: string };
      if (errBody.error) code = errBody.error;
      if (errBody.detail) detail = errBody.detail;
    } catch {
      // non-JSON error body
    }
    if (res.status === 401) {
      setCsrfToken(null);
      unauthorizedHandler?.();
    }
    throw new ApiClientError(res.status, code, detail);
  }

  if (res.status === 204) {
    return undefined as T;
  }

  return (await res.json()) as T;
}

export async function fetchSession(
  opts?: typeof fetch | RequestOptions
): Promise<SessionInfo | null> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  try {
    const session = await apiRequest<SessionInfo>('/api/session', { fetchImpl, signal });
    setCsrfToken(session.csrf_token);
    return session;
  } catch (err) {
    if (err instanceof ApiClientError && err.status === 401) {
      setCsrfToken(null);
      return null;
    }
    throw err;
  }
}

export async function logout(opts?: typeof fetch | RequestOptions): Promise<void> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  try {
    await apiRequest<void>('/api/auth/logout', { method: 'POST', fetchImpl, signal });
  } catch (err) {
    if (err instanceof ApiClientError && err.status === 401) {
      // Session already expired/revoked on server; local cleanup still completes cleanly.
      return;
    }
    throw err;
  } finally {
    setCsrfToken(null);
  }
}

export async function listCases(
  params: {
    assignee?: string;
    status?: string;
    cursor?: string;
    limit?: number;
  } = {},
  opts?: typeof fetch | RequestOptions
): Promise<ListCasesResponse> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  const qs = new URLSearchParams();
  if (params.assignee) qs.set('assignee', params.assignee);
  if (params.status) qs.set('status', params.status);
  if (params.cursor) qs.set('cursor', params.cursor);
  if (params.limit) qs.set('limit', String(params.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return apiRequest<ListCasesResponse>(`/api/cases${suffix}`, { fetchImpl, signal });
}

export async function createCase(
  payload: { title: string; priority: Priority },
  opts?: typeof fetch | RequestOptions
): Promise<CaseListItem> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest<CaseListItem>('/api/cases', {
    method: 'POST',
    body: payload,
    fetchImpl,
    signal
  });
}

export async function getCase(
  id: string,
  opts?: typeof fetch | RequestOptions
): Promise<CaseDetailResponse> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest<CaseDetailResponse>(`/api/cases/${encodeURIComponent(id)}`, {
    fetchImpl,
    signal
  });
}

export async function updateCaseStatus(
  id: string,
  status: CaseStatus,
  opts?: typeof fetch | RequestOptions
): Promise<{ id: string; status: CaseStatus; updated_at: string }> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest(`/api/cases/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: { status },
    fetchImpl,
    signal
  });
}

export async function updateAssignee(
  id: string,
  assigneeId: string | null,
  expectedAssigneeId: string | null,
  opts?: typeof fetch | RequestOptions
): Promise<{ id: string; current_assignee_id: string | null; updated_at: string }> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest(`/api/cases/${encodeURIComponent(id)}/assignee`, {
    method: 'PATCH',
    body: { assignee_id: assigneeId, expected_assignee_id: expectedAssigneeId },
    fetchImpl,
    signal
  });
}

export interface ListFindingsParams {
  q?: string;
  cve_id?: string;
  source_label?: string;
  cursor?: string;
  limit?: number;
}

export interface IngestFindingInput {
  source_label: string;
  observed_at: string;
  summary: string;
  source_reference?: string | null;
  cve_id?: string | null;
}

export interface IngestFindingsResponse {
  ingested: number;
  storage: 'clickhouse' | 'postgres';
  ids: string[];
}

export type AnalyticsStorageMode = 'hybrid_clickhouse' | 'postgres_only' | 'postgres_fallback';

export interface TopCveCount {
  cve_id: string;
  count: number;
}

export interface AnalyticsSummaryResponse {
  storage_mode: AnalyticsStorageMode;
  findings_total: number;
  findings_last_24h: number;
  top_cves: TopCveCount[];
  handoffs_acknowledged: number;
  p50_handoff_ack_seconds: number | null;
  p95_handoff_ack_seconds: number | null;
  investigations_total: number;
  investigations_kev_listed: number;
  p50_investigation_ms: number | null;
}

export async function listFindings(
  opts?: typeof fetch | RequestOptions
): Promise<FindingView[]>;
export async function listFindings(
  params?: ListFindingsParams,
  opts?: typeof fetch | RequestOptions
): Promise<FindingView[]>;
export async function listFindings(
  paramsOrOpts?: ListFindingsParams | typeof fetch | RequestOptions,
  maybeOpts?: typeof fetch | RequestOptions
): Promise<FindingView[]> {
  let params: ListFindingsParams = {};
  let resolvedOpts: typeof fetch | RequestOptions | undefined = maybeOpts;

  if (typeof paramsOrOpts === 'function') {
    resolvedOpts = paramsOrOpts;
  } else if (
    paramsOrOpts &&
    maybeOpts === undefined &&
    ('fetchImpl' in paramsOrOpts || 'signal' in paramsOrOpts) &&
    !(
      'q' in paramsOrOpts ||
      'cve_id' in paramsOrOpts ||
      'source_label' in paramsOrOpts ||
      'cursor' in paramsOrOpts ||
      'limit' in paramsOrOpts
    )
  ) {
    resolvedOpts = paramsOrOpts as RequestOptions;
  } else if (paramsOrOpts && typeof paramsOrOpts === 'object') {
    params = paramsOrOpts as ListFindingsParams;
  }

  const { fetchImpl, signal } = resolveRequestOptions(resolvedOpts);
  const qs = new URLSearchParams();
  if (params.q?.trim()) qs.set('q', params.q.trim());
  if (params.cve_id?.trim()) qs.set('cve_id', params.cve_id.trim());
  if (params.source_label?.trim()) qs.set('source_label', params.source_label.trim());
  if (params.cursor) qs.set('cursor', params.cursor);
  if (params.limit !== undefined) qs.set('limit', String(params.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return apiRequest<FindingView[]>(`/api/findings${suffix}`, { fetchImpl, signal });
}

export async function createFinding(
  payload: IngestFindingInput,
  opts?: typeof fetch | RequestOptions
): Promise<FindingView> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest<FindingView>('/api/findings', {
    method: 'POST',
    body: payload,
    fetchImpl,
    signal
  });
}

export async function ingestFindingsBatch(
  items: IngestFindingInput[],
  opts?: typeof fetch | RequestOptions
): Promise<IngestFindingsResponse> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest<IngestFindingsResponse>('/api/findings/ingest', {
    method: 'POST',
    body: { items },
    fetchImpl,
    signal
  });
}

export async function getAnalyticsSummary(
  opts?: typeof fetch | RequestOptions
): Promise<AnalyticsSummaryResponse> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest<AnalyticsSummaryResponse>('/api/analytics/summary', { fetchImpl, signal });
}

export async function linkFinding(
  caseId: string,
  findingId: string,
  opts?: typeof fetch | RequestOptions
): Promise<void> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  await apiRequest(
    `/api/cases/${encodeURIComponent(caseId)}/findings/${encodeURIComponent(findingId)}`,
    { method: 'PUT', fetchImpl, signal }
  );
}

export async function detachFinding(
  caseId: string,
  findingId: string,
  opts?: typeof fetch | RequestOptions
): Promise<void> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  await apiRequest(
    `/api/cases/${encodeURIComponent(caseId)}/findings/${encodeURIComponent(findingId)}`,
    { method: 'DELETE', fetchImpl, signal }
  );
}

export async function getCurrentHandoff(
  caseId: string,
  opts?: typeof fetch | RequestOptions
): Promise<HandoffRevisionView | null> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest<HandoffRevisionView | null>(
    `/api/cases/${encodeURIComponent(caseId)}/handoff`,
    { fetchImpl, signal }
  );
}

export async function getHandoffHistory(
  caseId: string,
  beforeRevision?: number,
  opts?: typeof fetch | RequestOptions
): Promise<HandoffHistoryResponse> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  const qs = new URLSearchParams();
  if (beforeRevision !== undefined) {
    qs.set('before_revision', String(beforeRevision));
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return apiRequest<HandoffHistoryResponse>(
    `/api/cases/${encodeURIComponent(caseId)}/handoff/history${suffix}`,
    { fetchImpl, signal }
  );
}

export async function publishHandoff(
  caseId: string,
  payload: PublishHandoffPayload,
  opts?: typeof fetch | RequestOptions
): Promise<HandoffRevisionView> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest<HandoffRevisionView>(
    `/api/cases/${encodeURIComponent(caseId)}/handoff`,
    {
      method: 'POST',
      body: payload,
      fetchImpl,
      signal
    }
  );
}

export async function acknowledgeHandoff(
  caseId: string,
  revision: number,
  opts?: typeof fetch | RequestOptions
): Promise<AcknowledgmentResponse> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest<AcknowledgmentResponse>(
    `/api/cases/${encodeURIComponent(caseId)}/handoff/${encodeURIComponent(String(revision))}/acknowledgment`,
    { method: 'PUT', fetchImpl, signal }
  );
}

export interface StructuredQueryInputs {
  cve_id: string | null;
  topic_id: string | null;
  product_slug: string | null;
}

export interface InvestigationSourceView {
  source_id: string;
  url: string;
  title: string;
  excerpt: string;
  retrieved_at: string;
  advisory_class: string;
}

export interface SlmDraftView {
  applicability: 'affected' | 'unaffected' | 'unknown';
  evidence_ids: string[];
  missing: string[];
  observations?: { text: string; evidence_ids: string[] }[];
  hypotheses?: { text: string; evidence_ids: string[] }[];
  unknowns?: string[];
  suggested_verification_actions?: string[];
}

export interface NeonCritiqueView {
  claims: {
    claim_id: string;
    status: string;
    supporting_evidence_ids: string[];
    conflicting_evidence_ids: string[];
  }[];
  gaps: string[];
  suggested_corrections: string[];
}

export interface EnrichmentClaimView {
  claim: string;
  source_id: string;
  retrieved_at: string;
}

export interface EnrichmentDisagreementView {
  reason: string;
  source_ids: string[];
}

export interface InvestigationEnrichmentView {
  cve_id?: string | null;
  kev_status?: 'listed' | 'not_listed_as_of_check' | 'unverified';
  kev_checked_at?: string | null;
  kev_date_added?: string | null;
  kev_due_date?: string | null;
  kev_source_url?: string | null;
  affected_versions?: EnrichmentClaimView[];
  fixed_versions?: EnrichmentClaimView[];
  vendor_mitigation?: EnrichmentClaimView[];
  disagreements?: EnrichmentDisagreementView[];
  finding_map?: Record<string, string>;
  source_count?: number;
  local_exploitation_note?: string;
}

export interface InvestigationRunView {
  id: string;
  case_id: string;
  requester_id: string;
  request_id: string;
  query_inputs: StructuredQueryInputs;
  approved_query: string;
  selected_finding_ids: string[];
  request_deeper_review: boolean;
  status: 'queued' | 'running' | 'complete' | 'needs_review' | 'failed';
  stage: string;
  enrichment: InvestigationEnrichmentView | null;
  draft: SlmDraftView | null;
  review_recommendation: 'show_draft' | 'request_deeper_review' | 'insufficient_evidence' | null;
  critique: NeonCritiqueView | null;
  stage_outcomes: Record<string, string>;
  failure_reason: string | null;
  model_version: string | null;
  prompt_version: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  sources: InvestigationSourceView[];
}

export const INVESTIGATION_TOPICS: { id: string; label: string; phrase: string }[] = [
  {
    id: 'cve_applicability',
    label: 'CVE applicability (affected / fixed versions)',
    phrase: 'vulnerability advisory affected fixed versions'
  },
  {
    id: 'kev_exploitation',
    label: 'CISA KEV active exploitation',
    phrase: 'CISA KEV active exploitation advisory'
  },
  {
    id: 'vendor_mitigation',
    label: 'Vendor mitigation / workaround',
    phrase: 'vendor security advisory mitigation workaround'
  },
  {
    id: 'distro_backport',
    label: 'Linux distro backport advisory (USN/RHSA/DSA)',
    phrase: 'Ubuntu Red Hat Debian security advisory backport'
  }
];

export const INVESTIGATION_PRODUCTS: { slug: string; label: string }[] = [
  { slug: 'openssh', label: 'OpenSSH' },
  { slug: 'openssl', label: 'OpenSSL' },
  { slug: 'apache-httpd', label: 'Apache HTTP Server' },
  { slug: 'nginx', label: 'NGINX' },
  { slug: 'ivanti-connect-secure', label: 'Ivanti Connect Secure' },
  { slug: 'palo-alto-panos', label: 'Palo Alto PAN-OS' },
  { slug: 'fortios', label: 'Fortinet FortiOS' },
  { slug: 'linux-kernel', label: 'Linux kernel' }
];

export function buildPublicQueryPreview(inputs: StructuredQueryInputs): string | null {
  const cve = inputs.cve_id?.trim() || null;
  const topic = inputs.topic_id?.trim() || null;
  const prod = inputs.product_slug?.trim() || null;

  const prodObj = prod ? INVESTIGATION_PRODUCTS.find((p) => p.slug === prod) : undefined;
  if (prod && !prodObj) return null;

  const topicObj = topic ? INVESTIGATION_TOPICS.find((t) => t.id === topic) : undefined;
  if (topic && !topicObj) return null;

  if (cve) {
    if (!/^CVE-\d{4}-\d{4,}$/.test(cve)) return null;
    const parts = [cve];
    if (prodObj) parts.push(prodObj.label);
    parts.push(topicObj ? topicObj.phrase : 'security advisory affected fixed versions');
    return parts.join(' ');
  }

  if (topicObj && prodObj) {
    return `${prodObj.label} ${topicObj.phrase}`;
  }
  return null;
}

export async function listInvestigations(
  caseId: string,
  opts?: typeof fetch | RequestOptions
): Promise<InvestigationRunView[]> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest<InvestigationRunView[]>(
    `/api/cases/${encodeURIComponent(caseId)}/investigations`,
    { fetchImpl, signal }
  );
}

export async function getInvestigation(
  caseId: string,
  runId: string,
  opts?: typeof fetch | RequestOptions
): Promise<InvestigationRunView> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest<InvestigationRunView>(
    `/api/cases/${encodeURIComponent(caseId)}/investigations/${encodeURIComponent(runId)}`,
    { fetchImpl, signal }
  );
}

export async function startInvestigation(
  caseId: string,
  payload: {
    request_id: string;
    selected_finding_ids: string[];
    query_inputs: StructuredQueryInputs;
    approved_query: string;
    request_deeper_review: boolean;
  },
  opts?: typeof fetch | RequestOptions
): Promise<{ run_id: string; status: string; approved_query: string }> {
  const { fetchImpl, signal } = resolveRequestOptions(opts);
  return apiRequest(`/api/cases/${encodeURIComponent(caseId)}/investigations`, {
    method: 'POST',
    body: payload,
    fetchImpl,
    signal
  });
}
