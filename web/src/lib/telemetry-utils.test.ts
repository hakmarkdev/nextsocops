import { describe, expect, it } from 'vitest';
import { MAX_TEXT_LENGTH } from './handoff-utils';
import {
  buildSampleIngestJson,
  formatAckSeconds,
  formatDurationMs,
  formatUtcDateTimeLocal,
  isValidUuid,
  MAX_BULK_INGEST_ITEMS,
  parseUtcDateTimeLocal,
  storageModeClasses,
  storageModeLabel,
  validateIngestBatch
} from './telemetry-utils';

describe('telemetry and validation utilities', () => {
  it('formats storage mode labels and classes including unknown fallback', () => {
    expect(storageModeLabel('hybrid_clickhouse')).toBe('Hybrid ClickHouse');
    expect(storageModeLabel('postgres_only')).toBe('PostgreSQL');
    expect(storageModeLabel('postgres_fallback')).toBe('Postgres Fallback');
    expect(storageModeLabel('custom_store')).toBe('custom_store');
    expect(storageModeLabel('')).toBe('Unknown');

    expect(storageModeClasses('hybrid_clickhouse')).toContain('emerald');
    expect(storageModeClasses('postgres_only')).toContain('sky');
    expect(storageModeClasses('postgres_fallback')).toContain('amber');
    expect(storageModeClasses('custom_store')).toContain('slate');
  });

  it('formats ack seconds across invalid, s, m, and h boundaries', () => {
    expect(formatAckSeconds(null)).toBe('—');
    expect(formatAckSeconds(undefined)).toBe('—');
    expect(formatAckSeconds(Number.NaN)).toBe('—');
    expect(formatAckSeconds(Number.POSITIVE_INFINITY)).toBe('—');
    expect(formatAckSeconds(Number.NEGATIVE_INFINITY)).toBe('—');
    expect(formatAckSeconds(-5)).toBe('—');

    expect(formatAckSeconds(0)).toBe('0s');
    expect(formatAckSeconds(59)).toBe('59s');
    expect(formatAckSeconds(60)).toBe('1.0m');
    expect(formatAckSeconds(90)).toBe('1.5m');
    expect(formatAckSeconds(3599)).toBe('60.0m');
    expect(formatAckSeconds(3600)).toBe('1.0h');
    expect(formatAckSeconds(5400)).toBe('1.5h');
  });

  it('formats duration ms across invalid, ms, and s boundaries', () => {
    expect(formatDurationMs(null)).toBe('—');
    expect(formatDurationMs(undefined)).toBe('—');
    expect(formatDurationMs(Number.NaN)).toBe('—');
    expect(formatDurationMs(Number.POSITIVE_INFINITY)).toBe('—');
    expect(formatDurationMs(Number.NEGATIVE_INFINITY)).toBe('—');
    expect(formatDurationMs(-1)).toBe('—');

    expect(formatDurationMs(0)).toBe('0ms');
    expect(formatDurationMs(999)).toBe('999ms');
    expect(formatDurationMs(1000)).toBe('1.0s');
    expect(formatDurationMs(1605)).toBe('1.6s');
  });

  it('roundtrips buildSampleIngestJson through validateIngestBatch', () => {
    const fixedNow = new Date('2026-11-29T12:00:00.000Z');
    const json = buildSampleIngestJson(fixedNow);
    const result = validateIngestBatch(json);
    expect(result.ok).toBe(true);
    if (!result.ok) return;

    expect(result.findings).toHaveLength(2);
    expect(result.findings[0]?.observed_at).toBe('2026-11-29T11:45:00.000Z');
    expect(result.findings[0]?.cve_id).toBe('CVE-2024-6387');
    expect(result.findings[1]?.observed_at).toBe('2026-11-29T12:00:00.000Z');
    expect(result.findings[1]?.cve_id).toBe('CVE-2024-3400');
  });

  it('accepts valid array and { findings: [...] } payloads and normalizes lowercase CVE IDs', () => {
    const baseItem = {
      source_label: '  SIEM Sensor  ',
      observed_at: '2026-11-29T08:30:00Z',
      summary: '  SSH pre-auth crash spike  ',
      source_reference: '   ',
      cve_id: '  cve-2024-6387  '
    };

    const arrayResult = validateIngestBatch(JSON.stringify([baseItem]));
    expect(arrayResult).toEqual({
      ok: true,
      findings: [
        {
          source_label: 'SIEM Sensor',
          observed_at: '2026-11-29T08:30:00.000Z',
          summary: 'SSH pre-auth crash spike',
          source_reference: null,
          cve_id: 'CVE-2024-6387'
        }
      ]
    });

    const envelopeResult = validateIngestBatch(
      JSON.stringify({
        findings: [
          {
            source_label: 'EDR',
            observed_at: '2026-11-29T08:45:00+00:00',
            summary: 'Suspicious child process'
          }
        ]
      })
    );
    expect(envelopeResult).toEqual({
      ok: true,
      findings: [
        {
          source_label: 'EDR',
          observed_at: '2026-11-29T08:45:00.000Z',
          summary: 'Suspicious child process',
          source_reference: null,
          cve_id: null
        }
      ]
    });
  });

  it('rejects malformed, empty, oversized, and invalid-field ingest batches', () => {
    expect(validateIngestBatch('')).toEqual({ ok: false, error: 'Input must be valid JSON.' });
    expect(validateIngestBatch('{bad json')).toEqual({ ok: false, error: 'Input must be valid JSON.' });
    expect(validateIngestBatch('{"not_findings": []}')).toEqual({
      ok: false,
      error: 'Payload must be a JSON array of SIEM findings.'
    });
    expect(validateIngestBatch('[]')).toEqual({
      ok: false,
      error: 'Provide between 1 and 1,000 findings per batch.'
    });
    expect(validateIngestBatch('{"findings": []}')).toEqual({
      ok: false,
      error: 'Provide between 1 and 1,000 findings per batch.'
    });

    const makeItem = (overrides: Record<string, unknown> = {}) => ({
      source_label: 'SIEM',
      observed_at: '2026-11-29T08:00:00Z',
      summary: 'Valid summary',
      ...overrides
    });

    const atLimit = Array.from({ length: MAX_BULK_INGEST_ITEMS }, () => makeItem());
    expect(validateIngestBatch(JSON.stringify(atLimit)).ok).toBe(true);

    const overLimit = Array.from({ length: MAX_BULK_INGEST_ITEMS + 1 }, () => makeItem());
    expect(validateIngestBatch(JSON.stringify(overLimit))).toEqual({
      ok: false,
      error: 'Provide between 1 and 1,000 findings per batch.'
    });

    expect(validateIngestBatch(JSON.stringify(['not-an-object']))).toEqual({
      ok: false,
      error: 'Item #1 must be a JSON object.'
    });

    expect(
      validateIngestBatch(JSON.stringify([makeItem({ source_label: 'a'.repeat(121) })]))
    ).toEqual({
      ok: false,
      error: 'Item #1: source_label is required (1..=120 chars).'
    });

    expect(
      validateIngestBatch(JSON.stringify([makeItem({ observed_at: 'not-a-timestamp' })]))
    ).toEqual({
      ok: false,
      error: 'Item #1: observed_at must be a valid ISO-8601 timestamp.'
    });

    expect(
      validateIngestBatch(JSON.stringify([makeItem({ summary: 'x'.repeat(MAX_TEXT_LENGTH + 1) })]))
    ).toEqual({
      ok: false,
      error: `Item #1: summary is required (1..=${MAX_TEXT_LENGTH} chars).`
    });

    expect(
      validateIngestBatch(JSON.stringify([makeItem({ source_reference: 'r'.repeat(501) })]))
    ).toEqual({
      ok: false,
      error: 'Item #1: source_reference must be at most 500 chars.'
    });

    expect(validateIngestBatch(JSON.stringify([makeItem({ cve_id: 'CVE-2024-123' })]))).toEqual({
      ok: false,
      error: 'Item #1: cve_id must match CVE-YYYY-NNNN.'
    });

    expect(validateIngestBatch(JSON.stringify([makeItem({ cve_id: 'cve-24-6387' })]))).toEqual({
      ok: false,
      error: 'Item #1: cve_id must match CVE-YYYY-NNNN.'
    });
  });

  it('validates UUIDs strictly and rejects traversal or malformed IDs', () => {
    expect(isValidUuid('11111111-2222-3333-4444-555555555555')).toBe(true);
    expect(isValidUuid('ABCDEF01-2345-6789-abcd-ef0123456789')).toBe(true);
    expect(isValidUuid('')).toBe(false);
    expect(isValidUuid('not-a-uuid')).toBe(false);
    expect(isValidUuid('../cases')).toBe(false);
    expect(isValidUuid('11111111-2222-3333-4444-55555555555')).toBe(false);
    expect(isValidUuid('11111111-2222-3333-4444-55555555555g')).toBe(false);
  });

  it('formats and parses UTC datetime-local values and rejects invalid dates', () => {
    const sampleDate = new Date('2026-11-29T08:42:19.123Z');
    const localStr = formatUtcDateTimeLocal(sampleDate);
    expect(localStr).toBe('2026-11-29T08:42');
    expect(parseUtcDateTimeLocal(localStr)).toBe('2026-11-29T08:42:00.000Z');
    expect(parseUtcDateTimeLocal('2026-11-29T08:42:19')).toBe('2026-11-29T08:42:19.000Z');
    expect(parseUtcDateTimeLocal('2026-11-29T08:42:19Z')).toBe('2026-11-29T08:42:19.000Z');

    expect(formatUtcDateTimeLocal(new Date('invalid'))).toBe('');
    expect(parseUtcDateTimeLocal('')).toBeNull();
    expect(parseUtcDateTimeLocal('   ')).toBeNull();
    expect(parseUtcDateTimeLocal('not-a-date')).toBeNull();
    expect(parseUtcDateTimeLocal('2026-13-01T00:00')).toBeNull();
    expect(parseUtcDateTimeLocal('2026-02-30T12:00')).toBeNull();
    expect(parseUtcDateTimeLocal('2026-11-29T25:00')).toBeNull();
  });
});
