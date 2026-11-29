import { describe, expect, it } from 'vitest';
import {
  createEmptyDraft,
  handoffStateLabel,
  recoverDraftOnConflict,
  validateDraftForPublish
} from './handoff-utils';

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
  });

  it('formats all handoff states cleanly', () => {
    expect(handoffStateLabel('awaiting_acknowledgment')).toBe('Awaiting acknowledgment');
    expect(handoffStateLabel('acknowledged')).toBe('Acknowledged');
    expect(handoffStateLabel('recipient_changed')).toBe('Recipient changed');
  });

  it('validates required fields and citation bounds', () => {
    const draft = createEmptyDraft();
    expect(validateDraftForPublish(draft)).toContain('Assessment');

    draft.assessment = 'Assessed';
    draft.confidenceRationale = 'Evidence solid';
    draft.nextAction = 'Verify host';
    expect(validateDraftForPublish(draft)).toContain('at least 1');

    draft.citations = { f1: 'Host version matches' };
    expect(validateDraftForPublish(draft)).toBeNull();
  });
});
