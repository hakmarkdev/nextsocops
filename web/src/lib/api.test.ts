import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  acknowledgeHandoff,
  ApiClientError,
  buildPublicQueryPreview,
  createCase,
  createFinding,
  detachFinding,
  fetchSession,
  getAnalyticsSummary,
  getCase,
  getCsrfToken,
  getCurrentHandoff,
  getHandoffHistory,
  getInvestigation,
  ingestFindingsBatch,
  isAbortError,
  isSafeHttpsUrl,
  isValidUuid,
  linkFinding,
  listCases,
  listFindings,
  listInvestigations,
  logout,
  mintRequestId,
  publishHandoff,
  setCsrfToken,
  setUnauthorizedHandler,
  startInvestigation,
  updateAssignee,
  updateCaseStatus
} from './api';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' }
  });
}

afterEach(() => {
  setCsrfToken(null);
  setUnauthorizedHandler(null);
});

describe('api client helpers', () => {
  it('validates https-only URLs and rejects unsafe schemes', () => {
    expect(isSafeHttpsUrl('https://nvd.nist.gov/vuln/detail/CVE-2024-6387')).toBe(true);
    expect(isSafeHttpsUrl('http://nvd.nist.gov/vuln/detail/CVE-2024-6387')).toBe(false);
    expect(isSafeHttpsUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeHttpsUrl('data:text/html,<script>alert(1)</script>')).toBe(false);
    expect(isSafeHttpsUrl('EVT-101')).toBe(false);
    expect(isSafeHttpsUrl('')).toBe(false);
    expect(isSafeHttpsUrl(null)).toBe(false);
  });

  it('validates UUID format and rejects path traversal strings', () => {
    expect(isValidUuid('11111111-2222-3333-4444-555555555555')).toBe(true);
    expect(isValidUuid('ABCDEF01-2345-6789-abcd-ef0123456789')).toBe(true);
    expect(isValidUuid('../findings')).toBe(false);
    expect(isValidUuid('..%2Fsession')).toBe(false);
    expect(isValidUuid('')).toBe(false);
    expect(isValidUuid(null)).toBe(false);
  });

  it('detects AbortError cleanly', () => {
    expect(isAbortError(new DOMException('aborted', 'AbortError'))).toBe(true);
    expect(isAbortError({ name: 'AbortError' })).toBe(true);
    expect(isAbortError(new Error('other'))).toBe(false);
    expect(isAbortError(null)).toBe(false);
  });

  it('mints unique UUID request IDs', () => {
    const a = mintRequestId();
    const b = mintRequestId();
    expect(a).not.toBe(b);
    expect(isValidUuid(a)).toBe(true);
    expect(isValidUuid(b)).toBe(true);
  });

  it('injects X-CSRF-Token on mutations and omits it on GET requests', async () => {
    const mockFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        jsonResponse({
          member_id: 'm1',
          team_id: 't1',
          display_name: 'Alice',
          role: 'analyst',
          csrf_token: 'csrf-xyz'
        })
      )
      .mockResolvedValueOnce(jsonResponse({ items: [], next_cursor: null }))
      .mockResolvedValueOnce(
        jsonResponse(
          {
            id: 'c1',
            title: 'Test case',
            priority: 'high',
            status: 'open',
            created_by: 'm1',
            current_assignee_id: null,
            current_assignee_name: null,
            latest_revision: null,
            handoff_state: null,
            created_at: '2026-11-29T00:00:00Z',
            updated_at: '2026-11-29T00:00:00Z'
          },
          201
        )
      );

    const session = await fetchSession(mockFetch);
    expect(session?.csrf_token).toBe('csrf-xyz');

    await listCases({}, mockFetch);
    const getHeaders = mockFetch.mock.calls[1]?.[1]?.headers as Record<string, string>;
    expect(getHeaders['X-CSRF-Token']).toBeUndefined();

    await createCase({ title: 'Test case', priority: 'high' }, mockFetch);
    const postHeaders = mockFetch.mock.calls[2]?.[1]?.headers as Record<string, string>;
    expect(postHeaders['X-CSRF-Token']).toBe('csrf-xyz');
  });

  it('handles 401 session expiration, invokes unauthorized handler, and recovers on logout 401', async () => {
    const onUnauthorized = vi.fn();
    setUnauthorizedHandler(onUnauthorized);
    setCsrfToken('old-token');

    const unauthFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ error: 'unauthorized' }, 401));
    expect(await fetchSession(unauthFetch)).toBeNull();
    expect(getCsrfToken()).toBeNull();
    expect(onUnauthorized).toHaveBeenCalledTimes(1);

    // Logout with 204 sends CSRF and clears token
    setCsrfToken('live-token');
    const okLogoutFetch = vi.fn<typeof fetch>().mockResolvedValueOnce(new Response(null, { status: 204 }));
    await logout(okLogoutFetch);
    expect((okLogoutFetch.mock.calls[0]?.[1]?.headers as Record<string, string>)['X-CSRF-Token']).toBe(
      'live-token'
    );
    expect(getCsrfToken()).toBeNull();

    // Logout when server already expired session (401) resolves cleanly and clears CSRF
    setCsrfToken('stale-token');
    const expiredLogoutFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ error: 'unauthorized' }, 401));
    await expect(logout(expiredLogoutFetch)).resolves.toBeUndefined();
    expect(getCsrfToken()).toBeNull();
    expect(onUnauthorized).toHaveBeenCalledTimes(2);
  });

  it('throws typed ApiClientError for JSON errors and falls back cleanly on non-JSON error bodies', async () => {
    const conflictFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ error: 'stale_revision', detail: 'expected 1' }, 409));
    await expect(createCase({ title: 'Dup', priority: 'low' }, conflictFetch)).rejects.toMatchObject({
      status: 409,
      code: 'stale_revision',
      detail: 'expected 1'
    } satisfies Partial<ApiClientError>);

    const badGatewayFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response('<html>502 Bad Gateway</html>', { status: 502 }));
    await expect(listFindings(badGatewayFetch)).rejects.toMatchObject({
      status: 502,
      code: 'http_502',
      detail: undefined
    } satisfies Partial<ApiClientError>);
  });

  it('encodes listCases query parameters cleanly', async () => {
    const mockFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ items: [], next_cursor: null }));

    await listCases(
      { assignee: 'me', status: 'open', cursor: '2026-11-29T00:00:00Z|abc', limit: 25 },
      mockFetch
    );
    expect(mockFetch.mock.calls[0]?.[0]).toBe(
      '/api/cases?assignee=me&status=open&cursor=2026-11-29T00%3A00%3A00Z%7Cabc&limit=25'
    );
  });

  it('encodes all path parameters to prevent client-side /api/* path traversal', async () => {
    setCsrfToken('csrf-1');
    const mockFetch = vi.fn<typeof fetch>().mockImplementation(async (url, init) => {
      if (init?.method === 'PUT' && String(url).includes('/findings/')) {
        return new Response(null, { status: 204 });
      }
      if (init?.method === 'DELETE') {
        return new Response(null, { status: 204 });
      }
      if (String(url).endsWith('/handoff') && (!init?.method || init.method === 'GET')) {
        return jsonResponse(null);
      }
      if (String(url).includes('/handoff/history')) {
        return jsonResponse({ items: [], next_before_revision: null });
      }
      if (String(url).includes('/investigations') && (!init?.method || init.method === 'GET')) {
        return jsonResponse(String(url).endsWith('/investigations') ? [] : { id: 'r1' });
      }
      return jsonResponse({ ok: true });
    });

    const evilCase = '../session';
    const evilFinding = '../other/id';
    const evilRun = '../../admin';

    await getCase(evilCase, mockFetch);
    await updateCaseStatus(evilCase, 'closed', mockFetch);
    await updateAssignee(evilCase, 'm2', 'm1', mockFetch);
    await linkFinding(evilCase, evilFinding, mockFetch);
    await detachFinding(evilCase, evilFinding, mockFetch);
    await getCurrentHandoff(evilCase, mockFetch);
    await getHandoffHistory(evilCase, 3, mockFetch);
    await publishHandoff(
      evilCase,
      {
        request_id: mintRequestId(),
        expected_revision: 0,
        recipient_id: 'm2',
        assessment: 'A',
        confidence_level: 'medium',
        confidence_rationale: 'R',
        next_action: 'N',
        open_questions: [],
        citations: [{ finding_id: 'f1', observation: 'O' }]
      },
      mockFetch
    );
    await acknowledgeHandoff(evilCase, 2, mockFetch);
    await listInvestigations(evilCase, mockFetch);
    await getInvestigation(evilCase, evilRun, mockFetch);
    await startInvestigation(
      evilCase,
      {
        request_id: mintRequestId(),
        selected_finding_ids: ['f1'],
        query_inputs: { cve_id: 'CVE-2024-6387', topic_id: null, product_slug: null },
        approved_query: 'CVE-2024-6387 security advisory affected fixed versions',
        request_deeper_review: false
      },
      mockFetch
    );

    const calledUrls = mockFetch.mock.calls.map((c) => String(c[0]));
    expect(calledUrls).toEqual([
      '/api/cases/..%2Fsession',
      '/api/cases/..%2Fsession',
      '/api/cases/..%2Fsession/assignee',
      '/api/cases/..%2Fsession/findings/..%2Fother%2Fid',
      '/api/cases/..%2Fsession/findings/..%2Fother%2Fid',
      '/api/cases/..%2Fsession/handoff',
      '/api/cases/..%2Fsession/handoff/history?before_revision=3',
      '/api/cases/..%2Fsession/handoff',
      '/api/cases/..%2Fsession/handoff/2/acknowledgment',
      '/api/cases/..%2Fsession/investigations',
      '/api/cases/..%2Fsession/investigations/..%2F..%2Fadmin',
      '/api/cases/..%2Fsession/investigations'
    ]);
  });

  it('exercises case, finding, handoff, and investigation client endpoints with expected methods and payloads', async () => {
    setCsrfToken('csrf-abc');
    const mockFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse({ id: 'c1', status: 'closed', updated_at: '2026-11-29T00:00:00Z' }))
      .mockResolvedValueOnce(
        jsonResponse({ id: 'c1', current_assignee_id: 'm2', updated_at: '2026-11-29T00:01:00Z' })
      )
      .mockResolvedValueOnce(jsonResponse({ id: 'f1', source_label: 'EDR' }, 201))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }))
      .mockResolvedValueOnce(jsonResponse(null))
      .mockResolvedValueOnce(jsonResponse({ items: [], next_before_revision: null }))
      .mockResolvedValueOnce(jsonResponse({ case_id: 'c1', revision: 1 }, 201))
      .mockResolvedValueOnce(
        jsonResponse({ case_id: 'c1', revision: 1, acknowledged_by: 'm2', acknowledged_at: '2026-11-29T00:02:00Z' })
      )
      .mockResolvedValueOnce(jsonResponse({ run_id: 'r1', status: 'queued', approved_query: 'Q' }, 202))
      .mockResolvedValueOnce(jsonResponse([{ id: 'r1', status: 'queued' }]))
      .mockResolvedValueOnce(jsonResponse({ id: 'r1', status: 'complete' }));

    await updateCaseStatus('c1', 'closed', mockFetch);
    await updateAssignee('c1', 'm2', null, mockFetch);
    await createFinding(
      { source_label: 'EDR', observed_at: '2026-11-29T00:00:00Z', summary: 'Alert' },
      mockFetch
    );
    await linkFinding('c1', 'f1', mockFetch);
    await detachFinding('c1', 'f1', mockFetch);
    expect(await getCurrentHandoff('c1', mockFetch)).toBeNull();
    expect(await getHandoffHistory('c1', undefined, mockFetch)).toEqual({
      items: [],
      next_before_revision: null
    });
    const reqId = mintRequestId();
    const published = await publishHandoff(
      'c1',
      {
        request_id: reqId,
        expected_revision: 0,
        recipient_id: 'm2',
        assessment: 'Checked',
        confidence_level: 'high',
        confidence_rationale: 'Logs',
        next_action: 'Patch',
        open_questions: [],
        citations: [{ finding_id: 'f1', observation: 'Seen on host' }]
      },
      mockFetch
    );
    expect(published.revision).toBe(1);
    const ack = await acknowledgeHandoff('c1', 1, mockFetch);
    expect(ack.acknowledged_by).toBe('m2');

    const started = await startInvestigation(
      'c1',
      {
        request_id: mintRequestId(),
        selected_finding_ids: ['f1'],
        query_inputs: { cve_id: 'CVE-2024-6387', topic_id: null, product_slug: null },
        approved_query: 'CVE-2024-6387 security advisory affected fixed versions',
        request_deeper_review: true
      },
      mockFetch
    );
    expect(started.run_id).toBe('r1');
    expect(await listInvestigations('c1', mockFetch)).toHaveLength(1);
    expect((await getInvestigation('c1', 'r1', mockFetch)).status).toBe('complete');

    // Verify HTTP methods
    const methods = mockFetch.mock.calls.map((c) => c[1]?.method);
    expect(methods).toEqual([
      'PATCH',
      'PATCH',
      'POST',
      'PUT',
      'DELETE',
      'GET',
      'GET',
      'POST',
      'PUT',
      'POST',
      'GET',
      'GET'
    ]);
  });

  it('builds deterministic public query previews matching server validation rules', () => {
    expect(
      buildPublicQueryPreview({
        cve_id: 'CVE-2024-6387',
        topic_id: null,
        product_slug: 'openssh'
      })
    ).toBe('CVE-2024-6387 OpenSSH security advisory affected fixed versions');

    expect(
      buildPublicQueryPreview({
        cve_id: 'CVE-2024-6387',
        topic_id: 'kev_exploitation',
        product_slug: null
      })
    ).toBe('CVE-2024-6387 CISA KEV active exploitation advisory');

    expect(
      buildPublicQueryPreview({
        cve_id: 'BAD-CVE',
        topic_id: null,
        product_slug: null
      })
    ).toBeNull();

    // Unknown product_slug or topic_id with a valid CVE must return null (matching backend 422)
    expect(
      buildPublicQueryPreview({
        cve_id: 'CVE-2024-6387',
        topic_id: null,
        product_slug: 'unknown-product'
      })
    ).toBeNull();

    expect(
      buildPublicQueryPreview({
        cve_id: 'CVE-2024-6387',
        topic_id: 'unknown-topic',
        product_slug: null
      })
    ).toBeNull();

    expect(
      buildPublicQueryPreview({
        cve_id: null,
        topic_id: 'distro_backport',
        product_slug: 'openssl'
      })
    ).toBe('OpenSSL Ubuntu Red Hat Debian security advisory backport');

    // Product without topic (and no CVE) or topic without product must return null
    expect(
      buildPublicQueryPreview({
        cve_id: null,
        topic_id: null,
        product_slug: 'openssl'
      })
    ).toBeNull();
    expect(
      buildPublicQueryPreview({
        cve_id: null,
        topic_id: 'distro_backport',
        product_slug: null
      })
    ).toBeNull();
  });

  it('fetches SOC analytics summary without sending X-CSRF-Token', async () => {
    setCsrfToken('csrf-analytics');
    const summaryPayload = {
      storage_mode: 'hybrid_clickhouse' as const,
      findings_total: 120,
      findings_last_24h: 18,
      top_cves: [{ cve_id: 'CVE-2024-6387', count: 9 }],
      handoffs_acknowledged: 14,
      p50_handoff_ack_seconds: 42.5,
      p95_handoff_ack_seconds: 195.0,
      investigations_total: 7,
      investigations_kev_listed: 3,
      p50_investigation_ms: 2150
    };
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValueOnce(jsonResponse(summaryPayload));

    const res = await getAnalyticsSummary({ fetchImpl: mockFetch });
    expect(res).toEqual(summaryPayload);
    expect(mockFetch.mock.calls[0]?.[0]).toBe('/api/analytics/summary');
    const init = mockFetch.mock.calls[0]?.[1];
    expect(init?.method).toBe('GET');
    expect((init?.headers as Record<string, string>)['X-CSRF-Token']).toBeUndefined();
  });

  it('posts bulk finding ingestion batch with X-CSRF-Token and items envelope', async () => {
    setCsrfToken('csrf-ingest');
    const items = [
      {
        source_label: 'SIEM',
        observed_at: '2026-11-29T08:00:00Z',
        summary: 'Pre-auth sshd crash spike',
        source_reference: 'SIEM-42',
        cve_id: 'CVE-2024-6387'
      }
    ];
    const mockResponse = {
      ingested: 1,
      storage: 'clickhouse' as const,
      ids: ['11111111-2222-3333-4444-555555555555']
    };
    const mockFetch = vi.fn<typeof fetch>().mockResolvedValueOnce(jsonResponse(mockResponse, 201));

    const res = await ingestFindingsBatch(items, { fetchImpl: mockFetch });
    expect(res).toEqual(mockResponse);
    expect(mockFetch.mock.calls[0]?.[0]).toBe('/api/findings/ingest');
    const init = mockFetch.mock.calls[0]?.[1];
    expect(init?.method).toBe('POST');
    expect((init?.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-ingest');
    expect(JSON.parse(String(init?.body))).toEqual({ items });
  });

  it('supports backward-compatible listFindings calls and encodes search query params', async () => {
    const controller = new AbortController();
    const mockFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(jsonResponse([]))
      .mockResolvedValueOnce(jsonResponse([]))
      .mockResolvedValueOnce(jsonResponse([]));

    await listFindings(mockFetch);
    await listFindings({ signal: controller.signal, fetchImpl: mockFetch });
    await listFindings(
      {
        q: '  sshd crash  ',
        cve_id: 'CVE-2024-6387',
        source_label: 'SIEM',
        limit: 50
      },
      { fetchImpl: mockFetch, signal: controller.signal }
    );

    expect(mockFetch.mock.calls[0]?.[0]).toBe('/api/findings');
    expect(mockFetch.mock.calls[1]?.[0]).toBe('/api/findings');
    expect(mockFetch.mock.calls[1]?.[1]?.signal).toBe(controller.signal);
    expect(mockFetch.mock.calls[2]?.[0]).toBe(
      '/api/findings?q=sshd+crash&cve_id=CVE-2024-6387&source_label=SIEM&limit=50'
    );
    expect(mockFetch.mock.calls[2]?.[1]?.signal).toBe(controller.signal);
  });
});
