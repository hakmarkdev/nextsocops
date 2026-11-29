import { describe, expect, it } from 'vitest';
import type { FindingView, InvestigationRunView } from './api';
import {
  buildHandoffDraftFromInvestigation,
  createEmptyDraft,
  handoffStateClasses,
  handoffStateLabel,
  isValidCveId,
  MAX_CITATIONS,
  MAX_OPEN_QUESTIONS,
  MAX_TEXT_LENGTH,
  priorityClasses,
  recoverDraftOnConflict,
  validateDraftForPublish
} from './handoff-utils';

function makeValidDraft() {
  const draft = createEmptyDraft();
  draft.assessment = 'Assessed';
  draft.confidenceRationale = 'Evidence solid';
  draft.nextAction = 'Verify host';
  draft.openQuestions = ['Any lateral movement?'];
  draft.citations = { f1: 'Host version matches' };
  return draft;
}

describe('handoff draft utilities', () => {
  it('preserves draft text and mints a fresh request_id UUID on 409 conflict', () => {
    const original = createEmptyDraft();
    original.assessment = 'Likely compromised credentials';
    original.confidenceLevel = 'high';
    original.confidenceRationale = 'Matched 3 correlated alerts';
    original.nextAction = 'Revoke active sessions';
    original.openQuestions = ['Was mail exfiltrated?'];
    original.citations = { f1: 'Anomalous login observed' };

    const recovered = recoverDraftOnConflict(original);
    expect(recovered.requestId).not.toBe(original.requestId);
    expect(recovered.assessment).toBe(original.assessment);
    expect(recovered.confidenceLevel).toBe('high');
    expect(recovered.openQuestions).toEqual(['Was mail exfiltrated?']);
    expect(recovered.citations).toEqual({ f1: 'Anomalous login observed' });
    // Ensure defensive copy
    recovered.openQuestions.push('Extra');
    recovered.citations.f2 = 'Other';
    expect(original.openQuestions).toHaveLength(1);
    expect(original.citations.f2).toBeUndefined();
  });

  it('formats all handoff states and priority styles cleanly', () => {
    expect(handoffStateLabel('awaiting_acknowledgment')).toBe('Awaiting acknowledgment');
    expect(handoffStateLabel('acknowledged')).toBe('Acknowledged');
    expect(handoffStateLabel('recipient_changed')).toBe('Recipient changed');
    expect(handoffStateClasses('awaiting_acknowledgment')).toContain('amber');
    expect(handoffStateClasses('acknowledged')).toContain('emerald');
    expect(handoffStateClasses('recipient_changed')).toContain('rose');
    expect(priorityClasses('critical')).toContain('rose');
    expect(priorityClasses('high')).toContain('orange');
    expect(priorityClasses('medium')).toContain('sky');
    expect(priorityClasses('low')).toContain('slate');
  });

  it('validates CVE IDs strictly against ^CVE-\\d{4}-\\d{4,}$', () => {
    expect(isValidCveId('CVE-2024-6387')).toBe(true);
    expect(isValidCveId('CVE-2025-123456')).toBe(true);
    expect(isValidCveId('cve-2024-6387')).toBe(false);
    expect(isValidCveId('CVE-2024-123')).toBe(false);
    expect(isValidCveId('CVE-24-6387')).toBe(false);
    expect(isValidCveId('not-a-cve')).toBe(false);
  });

  it('validates required fields, checked blank citations, detached findings, and upper bounds', () => {
    const empty = createEmptyDraft();
    expect(validateDraftForPublish(empty)).toContain('Assessment');

    const draft = makeValidDraft();
    expect(validateDraftForPublish(draft, new Set(['f1']))).toBeNull();

    // Checked citation with blank observation MUST fail even when another citation is valid
    const blankChecked = makeValidDraft();
    blankChecked.citations = { f1: 'Valid obs', f2: '   ' };
    expect(validateDraftForPublish(blankChecked, new Set(['f1', 'f2']))).toContain(
      'non-empty observation'
    );

    // Detached citation rejected when linkedFindingIds is provided
    const detached = makeValidDraft();
    detached.citations = { f1: 'Valid', f_detached: 'Still here' };
    expect(validateDraftForPublish(detached, new Set(['f1']))).toContain('detached');

    // Text length > 2000 rejected across every text field
    const longText = 'x'.repeat(MAX_TEXT_LENGTH + 1);
    const overAssessment = makeValidDraft();
    overAssessment.assessment = longText;
    expect(validateDraftForPublish(overAssessment)).toContain('2000');

    const overRationale = makeValidDraft();
    overRationale.confidenceRationale = longText;
    expect(validateDraftForPublish(overRationale)).toContain('2000');

    const overNext = makeValidDraft();
    overNext.nextAction = longText;
    expect(validateDraftForPublish(overNext)).toContain('2000');

    const overQuestion = makeValidDraft();
    overQuestion.openQuestions = [longText];
    expect(validateDraftForPublish(overQuestion)).toContain('2000');

    const overObs = makeValidDraft();
    overObs.citations = { f1: longText };
    expect(validateDraftForPublish(overObs)).toContain('2000');

    // > 20 open questions rejected
    const tooManyQuestions = makeValidDraft();
    tooManyQuestions.openQuestions = Array.from(
      { length: MAX_OPEN_QUESTIONS + 1 },
      (_, i) => `Q${i + 1}`
    );
    expect(validateDraftForPublish(tooManyQuestions)).toContain(`At most ${MAX_OPEN_QUESTIONS}`);

    // > 20 citations rejected
    const tooManyCitations = makeValidDraft();
    tooManyCitations.citations = Object.fromEntries(
      Array.from({ length: MAX_CITATIONS + 1 }, (_, i) => [`f${i + 1}`, `Obs ${i + 1}`])
    );
    expect(validateDraftForPublish(tooManyCitations)).toContain(`At most ${MAX_CITATIONS}`);

    // Exact boundary values (2000 chars, 20 questions, 20 citations) pass
    const exactBoundary = createEmptyDraft();
    const maxText = 'a'.repeat(MAX_TEXT_LENGTH);
    exactBoundary.assessment = maxText;
    exactBoundary.confidenceRationale = maxText;
    exactBoundary.nextAction = maxText;
    exactBoundary.openQuestions = Array.from({ length: MAX_OPEN_QUESTIONS }, () => maxText);
    exactBoundary.citations = Object.fromEntries(
      Array.from({ length: MAX_CITATIONS }, (_, i) => [`f${i + 1}`, maxText])
    );
    expect(validateDraftForPublish(exactBoundary)).toBeNull();
  });

  it('builds an editable handoff draft from an expanded SLM investigation run without including detached findings', () => {
    const linkedFindings: FindingView[] = [
      {
        id: '11111111-1111-1111-1111-111111111111',
        source_label: 'Host inventory',
        observed_at: '2026-11-29T00:00:00Z',
        summary: 'Bastion runs OpenSSH 9.6p1',
        source_reference: 'INV-42',
        cve_id: 'CVE-2024-6387',
        created_by: 'm1',
        created_at: '2026-11-29T00:00:00Z'
      }
    ];

    const run: InvestigationRunView = {
      id: 'run-1',
      case_id: 'case-1',
      requester_id: 'm1',
      request_id: 'req-1',
      query_inputs: { cve_id: 'CVE-2024-6387', topic_id: null, product_slug: 'openssh' },
      approved_query: 'CVE-2024-6387 OpenSSH security advisory affected fixed versions',
      selected_finding_ids: [
        '11111111-1111-1111-1111-111111111111',
        '22222222-2222-2222-2222-222222222222' // detached since run
      ],
      request_deeper_review: false,
      status: 'complete',
      stage: 'finished',
      enrichment: {
        cve_id: 'CVE-2024-6387',
        kev_status: 'not_listed_as_of_check',
        kev_checked_at: '2026-11-29T00:05:00Z',
        kev_date_added: null,
        source_count: 1
      },
      draft: {
        applicability: 'affected',
        evidence_ids: ['F1', 'F2', 'V1'],
        missing: ['LoginGraceTime config'],
        observations: [{ text: 'Host runs OpenSSH 9.6p1', evidence_ids: ['F1'] }],
        hypotheses: [{ text: 'Vulnerable unless LoginGraceTime is 0', evidence_ids: ['F1', 'V1'] }],
        unknowns: ['Whether Ubuntu backport is installed'],
        suggested_verification_actions: ['Inspect /etc/ssh/sshd_config LoginGraceTime']
      },
      review_recommendation: 'show_draft',
      critique: {
        claims: [
          {
            claim_id: 'C1',
            status: 'supported',
            supporting_evidence_ids: ['F1', 'V1'],
            conflicting_evidence_ids: []
          }
        ],
        gaps: ['Confirm exact distro package version'],
        suggested_corrections: ['Clarify Ubuntu USN applicability']
      },
      stage_outcomes: { tavily: 'ok', slm: 'ok', decision_1: 'ok', neon: 'ok' },
      failure_reason: null,
      model_version: 'qwen3.5-4b',
      prompt_version: 'nextsocops-slm-v1',
      created_at: '2026-11-29T00:04:00Z',
      started_at: '2026-11-29T00:04:01Z',
      finished_at: '2026-11-29T00:05:00Z',
      sources: []
    };

    const draft = buildHandoffDraftFromInvestigation(run, linkedFindings);
    expect(draft.requestId).not.toBe(run.request_id);
    expect(draft.assessment).toContain('CVE-2024-6387');
    expect(draft.assessment).toContain('affected');
    expect(draft.assessment).toContain('Host runs OpenSSH 9.6p1');
    expect(draft.assessment).toContain('Vulnerable unless LoginGraceTime is 0');
    expect(draft.confidenceLevel).toBe('medium');
    expect(draft.confidenceRationale).toContain('F1, F2, V1');
    expect(draft.confidenceRationale).toContain('not_listed_as_of_check');
    expect(draft.nextAction).toContain('Inspect /etc/ssh/sshd_config LoginGraceTime');
    expect(draft.openQuestions).toContain('Missing local fact: LoginGraceTime config');
    expect(draft.openQuestions).toContain('Whether Ubuntu backport is installed');
    expect(draft.openQuestions).toContain('Confirm exact distro package version');
    // Only linked finding F1 is cited; detached F2 is omitted
    expect(Object.keys(draft.citations)).toEqual(['11111111-1111-1111-1111-111111111111']);
    expect(draft.citations['11111111-1111-1111-1111-111111111111']).toContain('Host runs OpenSSH 9.6p1');
    // Prefilled draft passes publish validation cleanly
    expect(validateDraftForPublish(draft, new Set(linkedFindings.map((f) => f.id)))).toBeNull();
  });

  it('resolves F1..Fn citations and observations via enrichment.finding_map when worker order differs from selected_finding_ids', () => {
    const fOlder = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';
    const fNewer = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';
    const fDetachedBeforeExec = 'cccccccc-cccc-cccc-cccc-cccccccccccc';

    const linkedFindings: FindingView[] = [
      {
        id: fNewer,
        source_label: 'Scanner',
        observed_at: '2026-11-29T02:00:00Z',
        summary: 'Banner shows OpenSSH 9.6p1',
        source_reference: null,
        cve_id: 'CVE-2024-6387',
        created_by: 'm1',
        created_at: '2026-11-29T02:00:00Z'
      },
      {
        id: fOlder,
        source_label: 'Inventory',
        observed_at: '2026-11-29T01:00:00Z',
        summary: 'Host runs Ubuntu 24.04 LTS',
        source_reference: null,
        cve_id: null,
        created_by: 'm1',
        created_at: '2026-11-29T01:00:00Z'
      }
    ];

    // selected_finding_ids has detached first, then fNewer, then fOlder —
    // whereas the worker omitted the detached finding and ordered by observed_at ASC:
    // F1 -> fOlder, F2 -> fNewer.
    const run: InvestigationRunView = {
      id: 'run-map',
      case_id: 'case-1',
      requester_id: 'm1',
      request_id: 'req-map',
      query_inputs: { cve_id: 'CVE-2024-6387', topic_id: null, product_slug: 'openssh' },
      approved_query: 'CVE-2024-6387 OpenSSH security advisory affected fixed versions',
      selected_finding_ids: [fDetachedBeforeExec, fNewer, fOlder],
      request_deeper_review: false,
      status: 'complete',
      stage: 'finished',
      enrichment: {
        cve_id: 'CVE-2024-6387',
        kev_status: 'listed',
        kev_checked_at: '2026-11-29T02:05:00Z',
        kev_date_added: '2024-07-02',
        kev_due_date: '2024-07-23',
        kev_source_url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',
        affected_versions: [
          { claim: 'OpenSSH 8.5p1 to 9.7p1', source_id: 'V1', retrieved_at: '2026-11-29T02:05:00Z' }
        ],
        fixed_versions: [
          { claim: 'OpenSSH 9.8p1', source_id: 'V1', retrieved_at: '2026-11-29T02:05:00Z' }
        ],
        vendor_mitigation: [
          { claim: 'Set LoginGraceTime 0', source_id: 'V1', retrieved_at: '2026-11-29T02:05:00Z' }
        ],
        disagreements: [],
        finding_map: {
          F1: fOlder,
          F2: fNewer
        },
        source_count: 1
      },
      draft: {
        applicability: 'affected',
        evidence_ids: ['F1', 'F2', 'V1'],
        missing: [],
        observations: [
          { text: 'OS is Ubuntu 24.04 LTS', evidence_ids: ['F1'] },
          { text: 'OpenSSH banner is 9.6p1', evidence_ids: ['F2'] }
        ],
        hypotheses: [],
        unknowns: [],
        suggested_verification_actions: ['Patch openssh-server']
      },
      review_recommendation: 'show_draft',
      critique: null,
      stage_outcomes: { tavily: 'ok', slm: 'ok', decision_1: 'ok', neon: 'skipped_not_escalated' },
      failure_reason: null,
      model_version: 'qwen3.5-4b',
      prompt_version: 'nextsocops-slm-v2',
      created_at: '2026-11-29T02:04:00Z',
      started_at: '2026-11-29T02:04:01Z',
      finished_at: '2026-11-29T02:05:00Z',
      sources: []
    };

    const draft = buildHandoffDraftFromInvestigation(run, linkedFindings);
    expect(Object.keys(draft.citations)).toEqual([fOlder, fNewer]);
    expect(draft.citations[fOlder]).toBe('OS is Ubuntu 24.04 LTS');
    expect(draft.citations[fNewer]).toBe('OpenSSH banner is 9.6p1');
    expect(draft.citations[fDetachedBeforeExec]).toBeUndefined();
    expect(validateDraftForPublish(draft, new Set([fOlder, fNewer]))).toBeNull();
  });
});
