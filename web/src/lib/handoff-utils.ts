import { mintRequestId, type ConfidenceLevel, type HandoffState, type Priority } from './api';

export interface HandoffDraft {
  requestId: string;
  assessment: string;
  confidenceLevel: ConfidenceLevel;
  confidenceRationale: string;
  nextAction: string;
  openQuestions: string[];
  citations: Record<string, string>;
}

export function createEmptyDraft(): HandoffDraft {
  return {
    requestId: mintRequestId(),
    assessment: '',
    confidenceLevel: 'medium',
    confidenceRationale: '',
    nextAction: '',
    openQuestions: [''],
    citations: {}
  };
}

/**
 * Preserves the analyst's editable draft fields after a 409 conflict while
 * minting a fresh request_id UUID so the retried submission is never rejected
 * as a conflicting request_id reuse.
 */
export function recoverDraftOnConflict(draft: HandoffDraft): HandoffDraft {
  return {
    ...draft,
    requestId: mintRequestId(),
    openQuestions: [...draft.openQuestions],
    citations: { ...draft.citations }
  };
}

export function handoffStateLabel(state: HandoffState): string {
  switch (state) {
    case 'awaiting_acknowledgment':
      return 'Awaiting acknowledgment';
    case 'acknowledged':
      return 'Acknowledged';
    case 'recipient_changed':
      return 'Recipient changed';
  }
}

export function handoffStateClasses(state: HandoffState): string {
  switch (state) {
    case 'awaiting_acknowledgment':
      return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
    case 'acknowledged':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
    case 'recipient_changed':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
  }
}

export function priorityClasses(priority: Priority): string {
  switch (priority) {
    case 'critical':
      return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
    case 'high':
      return 'bg-orange-500/15 text-orange-300 border-orange-500/40';
    case 'medium':
      return 'bg-sky-500/15 text-sky-300 border-sky-500/40';
    case 'low':
      return 'bg-slate-500/15 text-slate-300 border-slate-600/50';
  }
}

export function validateDraftForPublish(draft: HandoffDraft): string | null {
  if (!draft.assessment.trim()) return 'Assessment is required.';
  if (!draft.confidenceRationale.trim()) return 'Confidence rationale is required.';
  if (!draft.nextAction.trim()) return 'Next action is required.';

  const nonEmptyQuestions = draft.openQuestions.map((q) => q.trim()).filter(Boolean);
  if (nonEmptyQuestions.length > 20) return 'At most 20 open questions are allowed.';

  const selectedCitations = Object.entries(draft.citations).filter(
    ([, obs]) => obs.trim().length > 0
  );
  if (selectedCitations.length === 0) {
    return 'Select at least 1 linked finding citation with an observation.';
  }
  if (selectedCitations.length > 20) {
    return 'At most 20 citations are allowed.';
  }
  return null;
}
