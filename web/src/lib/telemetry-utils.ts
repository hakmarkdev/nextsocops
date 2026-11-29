import type { IngestFindingInput } from './api';
import { isValidCveId, MAX_TEXT_LENGTH } from './handoff-utils';

export type BulkIngestFindingItem = IngestFindingInput;

export type ValidateIngestBatchResult =
  | { ok: true; findings: BulkIngestFindingItem[] }
  | { ok: false; error: string };

export const MAX_BULK_INGEST_ITEMS = 1000;
export const MAX_SOURCE_LABEL_LENGTH = 120;
export const MAX_SOURCE_REFERENCE_LENGTH = 500;

const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const LOCAL_DATETIME_PATTERN =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,3}))?)?$/;
const ISO_DATETIME_WITH_TZ_PATTERN =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})$/i;

export function storageModeLabel(storage: string): string {
  switch (storage) {
    case 'hybrid_clickhouse':
      return 'Hybrid ClickHouse';
    case 'postgres_only':
      return 'PostgreSQL';
    case 'postgres_fallback':
      return 'Postgres Fallback';
    default:
      return storage || 'Unknown';
  }
}

export function storageModeClasses(storage: string): string {
  switch (storage) {
    case 'hybrid_clickhouse':
      return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300';
    case 'postgres_only':
      return 'border-sky-500/40 bg-sky-500/15 text-sky-300';
    case 'postgres_fallback':
      return 'border-amber-500/40 bg-amber-500/15 text-amber-300';
    default:
      return 'border-slate-700 bg-slate-800 text-slate-300';
  }
}

export function formatAckSeconds(sec: number | null | undefined): string {
  if (sec === null || sec === undefined || !Number.isFinite(sec) || sec < 0) return '—';
  if (sec < 60) return `${Math.round(sec)}s`;
  if (sec < 3600) return `${(sec / 60).toFixed(1)}m`;
  return `${(sec / 3600).toFixed(1)}h`;
}

export function formatDurationMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return '—';
  if (ms < 1000) return `${Math.round(ms)}ms`;
  return `${(ms / 1000).toFixed(1)}s`;
}

export function buildSampleIngestJson(now: Date = new Date()): string {
  const older = new Date(now.getTime() - 15 * 60 * 1000);
  const sample: BulkIngestFindingItem[] = [
    {
      source_label: 'SIEM / Edge SSH Telemetry',
      observed_at: older.toISOString(),
      summary: 'Multiple pre-auth sshd SIGALRM connection drops observed on perimeter bastion.',
      source_reference: 'SIEM-ALERT-4012',
      cve_id: 'CVE-2024-6387'
    },
    {
      source_label: 'WAF / Gateway Sensor',
      observed_at: now.toISOString(),
      summary: 'Suspicious GlobalProtect telemetry path probe blocked at external firewall.',
      source_reference: 'https://security.paloaltonetworks.com/CVE-2024-3400',
      cve_id: 'CVE-2024-3400'
    }
  ];
  return JSON.stringify(sample, null, 2);
}

export function validateIngestBatch(raw: string): ValidateIngestBatchResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { ok: false, error: 'Input must be valid JSON.' };
  }

  let rawItems: unknown[];
  if (Array.isArray(parsed)) {
    rawItems = parsed;
  } else if (
    parsed !== null &&
    typeof parsed === 'object' &&
    Array.isArray((parsed as { findings?: unknown }).findings)
  ) {
    rawItems = (parsed as { findings: unknown[] }).findings;
  } else {
    return { ok: false, error: 'Payload must be a JSON array of SIEM findings.' };
  }

  if (rawItems.length === 0 || rawItems.length > MAX_BULK_INGEST_ITEMS) {
    return { ok: false, error: 'Provide between 1 and 1,000 findings per batch.' };
  }

  const validated: BulkIngestFindingItem[] = [];
  for (let i = 0; i < rawItems.length; i++) {
    const row = rawItems[i];
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      return { ok: false, error: `Item #${i + 1} must be a JSON object.` };
    }
    const record = row as Record<string, unknown>;
    const sourceLabel = typeof record.source_label === 'string' ? record.source_label.trim() : '';
    if (!sourceLabel || sourceLabel.length > MAX_SOURCE_LABEL_LENGTH) {
      return {
        ok: false,
        error: `Item #${i + 1}: source_label is required (1..=${MAX_SOURCE_LABEL_LENGTH} chars).`
      };
    }

    const observedAtRaw = typeof record.observed_at === 'string' ? record.observed_at.trim() : '';
    const observedDate = observedAtRaw ? new Date(observedAtRaw) : null;
    if (!observedAtRaw || !observedDate || Number.isNaN(observedDate.getTime())) {
      return {
        ok: false,
        error: `Item #${i + 1}: observed_at must be a valid ISO-8601 timestamp.`
      };
    }

    const summary = typeof record.summary === 'string' ? record.summary.trim() : '';
    if (!summary || summary.length > MAX_TEXT_LENGTH) {
      return {
        ok: false,
        error: `Item #${i + 1}: summary is required (1..=${MAX_TEXT_LENGTH} chars).`
      };
    }

    let sourceRef: string | null = null;
    if (record.source_reference !== undefined && record.source_reference !== null) {
      if (typeof record.source_reference !== 'string') {
        return { ok: false, error: `Item #${i + 1}: source_reference must be a string or null.` };
      }
      const trimmedRef = record.source_reference.trim();
      if (trimmedRef.length > MAX_SOURCE_REFERENCE_LENGTH) {
        return {
          ok: false,
          error: `Item #${i + 1}: source_reference must be at most ${MAX_SOURCE_REFERENCE_LENGTH} chars.`
        };
      }
      sourceRef = trimmedRef || null;
    }

    let cveId: string | null = null;
    if (record.cve_id !== undefined && record.cve_id !== null) {
      if (typeof record.cve_id !== 'string') {
        return { ok: false, error: `Item #${i + 1}: cve_id must be a string or null.` };
      }
      const trimmedCve = record.cve_id.trim();
      if (trimmedCve) {
        const normalizedCve = trimmedCve.toUpperCase();
        if (!isValidCveId(normalizedCve)) {
          return { ok: false, error: `Item #${i + 1}: cve_id must match CVE-YYYY-NNNN.` };
        }
        cveId = normalizedCve;
      }
    }

    validated.push({
      source_label: sourceLabel,
      observed_at: observedDate.toISOString(),
      summary,
      source_reference: sourceRef,
      cve_id: cveId
    });
  }

  return { ok: true, findings: validated };
}

export function isValidUuid(value: string): boolean {
  if (typeof value !== 'string') return false;
  return UUID_PATTERN.test(value);
}

export function formatUtcDateTimeLocal(date: Date = new Date()): string {
  if (Number.isNaN(date.getTime())) return '';
  return date.toISOString().slice(0, 16);
}

export function parseUtcDateTimeLocal(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  const localMatch = LOCAL_DATETIME_PATTERN.exec(trimmed);
  if (localMatch) {
    const year = Number(localMatch[1]);
    const month = Number(localMatch[2]);
    const day = Number(localMatch[3]);
    const hour = Number(localMatch[4]);
    const minute = Number(localMatch[5]);
    const second = Number(localMatch[6] ?? '0');
    const ms = Number((localMatch[7] ?? '').padEnd(3, '0'));

    const parsed = new Date(Date.UTC(year, month - 1, day, hour, minute, second, ms));
    if (
      Number.isNaN(parsed.getTime()) ||
      parsed.getUTCFullYear() !== year ||
      parsed.getUTCMonth() !== month - 1 ||
      parsed.getUTCDate() !== day ||
      parsed.getUTCHours() !== hour ||
      parsed.getUTCMinutes() !== minute ||
      parsed.getUTCSeconds() !== second
    ) {
      return null;
    }
    return parsed.toISOString();
  }

  const tzMatch = ISO_DATETIME_WITH_TZ_PATTERN.exec(trimmed);
  if (tzMatch) {
    const year = Number(tzMatch[1]);
    const month = Number(tzMatch[2]);
    const day = Number(tzMatch[3]);
    const hour = Number(tzMatch[4]);
    const minute = Number(tzMatch[5]);
    const second = Number(tzMatch[6] ?? '0');
    if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
      return null;
    }
    const checkRollover = new Date(Date.UTC(year, month - 1, day));
    if (
      checkRollover.getUTCFullYear() !== year ||
      checkRollover.getUTCMonth() !== month - 1 ||
      checkRollover.getUTCDate() !== day
    ) {
      return null;
    }
    const parsed = new Date(trimmed);
    if (Number.isNaN(parsed.getTime())) return null;
    return parsed.toISOString();
  }

  return null;
}
