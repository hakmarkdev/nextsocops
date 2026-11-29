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

export function setCsrfToken(token: string | null): void {
  cachedCsrfToken = token;
}

export function getCsrfToken(): string | null {
  return cachedCsrfToken;
}

async function apiRequest<T>(
  path: string,
  options: {
    method?: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
    body?: unknown;
    csrfToken?: string | null;
    fetchImpl?: typeof fetch;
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
    body: options.body !== undefined ? JSON.stringify(options.body) : undefined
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
    throw new ApiClientError(res.status, code, detail);
  }

  if (res.status === 204) {
    return undefined as T;
  }

  return (await res.json()) as T;
}

export async function fetchSession(fetchImpl?: typeof fetch): Promise<SessionInfo | null> {
  try {
    const session = await apiRequest<SessionInfo>('/api/session', { fetchImpl });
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

export async function logout(fetchImpl?: typeof fetch): Promise<void> {
  await apiRequest<void>('/api/auth/logout', { method: 'POST', fetchImpl });
  setCsrfToken(null);
}

export async function listCases(
  params: {
    assignee?: string;
    status?: string;
    cursor?: string;
    limit?: number;
  } = {},
  fetchImpl?: typeof fetch
): Promise<ListCasesResponse> {
  const qs = new URLSearchParams();
  if (params.assignee) qs.set('assignee', params.assignee);
  if (params.status) qs.set('status', params.status);
  if (params.cursor) qs.set('cursor', params.cursor);
  if (params.limit) qs.set('limit', String(params.limit));
  const suffix = qs.toString() ? `?${qs.toString()}` : '';
  return apiRequest<ListCasesResponse>(`/api/cases${suffix}`, { fetchImpl });
}

export async function createCase(
  payload: { title: string; priority: Priority },
  fetchImpl?: typeof fetch
): Promise<CaseListItem> {
  return apiRequest<CaseListItem>('/api/cases', { method: 'POST', body: payload, fetchImpl });
}

export async function getCase(id: string, fetchImpl?: typeof fetch): Promise<CaseDetailResponse> {
  return apiRequest<CaseDetailResponse>(`/api/cases/${id}`, { fetchImpl });
}

export async function updateCaseStatus(
  id: string,
  status: CaseStatus,
  fetchImpl?: typeof fetch
): Promise<{ id: string; status: CaseStatus; updated_at: string }> {
  return apiRequest(`/api/cases/${id}`, { method: 'PATCH', body: { status }, fetchImpl });
}

export async function updateAssignee(
  id: string,
  assigneeId: string | null,
  expectedAssigneeId: string | null,
  fetchImpl?: typeof fetch
): Promise<{ id: string; current_assignee_id: string | null; updated_at: string }> {
  return apiRequest(`/api/cases/${id}/assignee`, {
    method: 'PATCH',
    body: { assignee_id: assigneeId, expected_assignee_id: expectedAssigneeId },
    fetchImpl
  });
}

export async function listFindings(fetchImpl?: typeof fetch): Promise<FindingView[]> {
  return apiRequest<FindingView[]>('/api/findings', { fetchImpl });
}

export async function createFinding(
  payload: {
    source_label: string;
    observed_at: string;
    summary: string;
    source_reference?: string | null;
    cve_id?: string | null;
  },
  fetchImpl?: typeof fetch
): Promise<FindingView> {
  return apiRequest<FindingView>('/api/findings', { method: 'POST', body: payload, fetchImpl });
}

export async function linkFinding(
  caseId: string,
  findingId: string,
  fetchImpl?: typeof fetch
): Promise<void> {
  await apiRequest(`/api/cases/${caseId}/findings/${findingId}`, { method: 'PUT', fetchImpl });
}

export async function detachFinding(
  caseId: string,
  findingId: string,
  fetchImpl?: typeof fetch
): Promise<void> {
  await apiRequest(`/api/cases/${caseId}/findings/${findingId}`, { method: 'DELETE', fetchImpl });
}

export async function getCurrentHandoff(
  caseId: string,
  fetchImpl?: typeof fetch
): Promise<HandoffRevisionView | null> {
  return apiRequest<HandoffRevisionView | null>(`/api/cases/${caseId}/handoff`, { fetchImpl });
}

export async function getHandoffHistory(
  caseId: string,
  beforeRevision?: number,
  fetchImpl?: typeof fetch
): Promise<HandoffHistoryResponse> {
  const qs = beforeRevision ? `?before_revision=${beforeRevision}` : '';
  return apiRequest<HandoffHistoryResponse>(`/api/cases/${caseId}/handoff/history${qs}`, {
    fetchImpl
  });
}

export async function publishHandoff(
  caseId: string,
  payload: PublishHandoffPayload,
  fetchImpl?: typeof fetch
): Promise<HandoffRevisionView> {
  return apiRequest<HandoffRevisionView>(`/api/cases/${caseId}/handoff`, {
    method: 'POST',
    body: payload,
    fetchImpl
  });
}

export async function acknowledgeHandoff(
  caseId: string,
  revision: number,
  fetchImpl?: typeof fetch
): Promise<AcknowledgmentResponse> {
  return apiRequest<AcknowledgmentResponse>(
    `/api/cases/${caseId}/handoff/${revision}/acknowledgment`,
    { method: 'PUT', fetchImpl }
  );
}
