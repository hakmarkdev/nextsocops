import { describe, expect, it, vi } from 'vitest';
import {
  ApiClientError,
  buildPublicQueryPreview,
  createCase,
  fetchSession,
  isSafeHttpsUrl,
  mintRequestId,
  setCsrfToken
} from './api';

describe('api client helpers', () => {
  it('validates https-only URLs and rejects unsafe schemes', () => {
    expect(isSafeHttpsUrl('https://nvd.nist.gov/vuln/detail/CVE-2024-6387')).toBe(true);
    expect(isSafeHttpsUrl('http://nvd.nist.gov/vuln/detail/CVE-2024-6387')).toBe(false);
    expect(isSafeHttpsUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeHttpsUrl('data:text/html,<script>alert(1)</script>')).toBe(false);
    expect(isSafeHttpsUrl('')).toBe(false);
    expect(isSafeHttpsUrl(null)).toBe(false);
  });

  it('mints unique UUID request IDs', () => {
    const a = mintRequestId();
    const b = mintRequestId();
    expect(a).not.toBe(b);
    expect(a).toMatch(/^[0-9a-f-]{36}$/i);
  });

  it('injects X-CSRF-Token on mutations after session bootstrap', async () => {
    const mockFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            member_id: 'm1',
            team_id: 't1',
            display_name: 'Alice',
            role: 'analyst',
            csrf_token: 'csrf-xyz'
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        )
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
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
          }),
          { status: 201, headers: { 'Content-Type': 'application/json' } }
        )
      );

    const session = await fetchSession(mockFetch);
    expect(session?.csrf_token).toBe('csrf-xyz');

    await createCase({ title: 'Test case', priority: 'high' }, mockFetch);
    const secondCallInit = mockFetch.mock.calls[1]?.[1];
    expect((secondCallInit?.headers as Record<string, string>)['X-CSRF-Token']).toBe('csrf-xyz');
  });

  it('returns null on 401 session and throws typed ApiClientError on 409', async () => {
    setCsrfToken('old');
    const unauthFetch = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ error: 'unauthorized' }), { status: 401 })
      );
    expect(await fetchSession(unauthFetch)).toBeNull();

    const conflictFetch = vi.fn<typeof fetch>().mockResolvedValueOnce(
      new Response(JSON.stringify({ error: 'stale_revision', detail: 'expected 1' }), {
        status: 409
      })
    );
    await expect(
      createCase({ title: 'Dup', priority: 'low' }, conflictFetch)
    ).rejects.toMatchObject({
      status: 409,
      code: 'stale_revision',
      detail: 'expected 1'
    } satisfies Partial<ApiClientError>);
  });

  it('builds deterministic public query previews matching server rules', () => {
    expect(
      buildPublicQueryPreview({
        cve_id: 'CVE-2024-6387',
        topic_id: null,
        product_slug: 'openssh'
      })
    ).toBe('CVE-2024-6387 OpenSSH security advisory affected fixed versions');

    expect(
      buildPublicQueryPreview({
        cve_id: 'BAD-CVE',
        topic_id: null,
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
  });
});
