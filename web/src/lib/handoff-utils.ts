import {
  mintRequestId,
  type ConfidenceLevel,
  type FindingView,
  type HandoffState,
  type InvestigationRunView,
  type Priority
} from './api';

export const MAX_TEXT_LENGTH = 2000;
export const MAX_OPEN_QUESTIONS = 20;
export const MAX_CITATIONS = 20;
export const CVE_ID_PATTERN = /^CVE-\d{4}-\d{4,}$/;

export function isValidCveId(raw: string): boolean {
  return CVE_ID_PATTERN.test(raw.trim());
}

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

function capText(text: string, maxLen = MAX_TEXT_LENGTH): string {
  const trimmed = text.trim();
  if (trimmed.length <= maxLen) return trimmed;
  return `${trimmed.slice(0, maxLen - 1)}…`;
}

/**
 * Validates all handoff draft fields against the API contract:
 * - required assessment, confidence rationale, next action (<= 2,000 chars each)
 * - 0..20 open questions (<= 2,000 chars each)
 * - 1..20 checked citations, every checked citation must have a non-empty observation <= 2,000 chars
 * - when linkedFindingIds is supplied, every cited finding must still be linked to the case
 */
export function validateDraftForPublish(
  draft: HandoffDraft,
  linkedFindingIds?: ReadonlySet<string>
): string | null {
  const assessment = draft.assessment.trim();
  if (!assessment) return 'Assessment is required.';
  if (assessment.length > MAX_TEXT_LENGTH) {
    return `Assessment must be at most ${MAX_TEXT_LENGTH} characters.`;
  }

  const rationale = draft.confidenceRationale.trim();
  if (!rationale) return 'Confidence rationale is required.';
  if (rationale.length > MAX_TEXT_LENGTH) {
    return `Confidence rationale must be at most ${MAX_TEXT_LENGTH} characters.`;
  }

  const nextAction = draft.nextAction.trim();
  if (!nextAction) return 'Next action is required.';
  if (nextAction.length > MAX_TEXT_LENGTH) {
    return `Next action must be at most ${MAX_TEXT_LENGTH} characters.`;
  }

  const nonEmptyQuestions = draft.openQuestions.map((q) => q.trim()).filter(Boolean);
  if (nonEmptyQuestions.length > MAX_OPEN_QUESTIONS) {
    return `At most ${MAX_OPEN_QUESTIONS} open questions are allowed.`;
  }
  if (nonEmptyQuestions.some((q) => q.length > MAX_TEXT_LENGTH)) {
    return `Each open question must be at most ${MAX_TEXT_LENGTH} characters.`;
  }

  const citationEntries = Object.entries(draft.citations);
  if (citationEntries.length === 0) {
    return 'Select at least 1 linked finding citation with an observation.';
  }
  if (citationEntries.length > MAX_CITATIONS) {
    return `At most ${MAX_CITATIONS} citations are allowed.`;
  }

  if (linkedFindingIds) {
    const detached = citationEntries.filter(([id]) => !linkedFindingIds.has(id));
    if (detached.length > 0) {
      return 'Remove detached finding citations before publishing.';
    }
  }

  for (const [, obs] of citationEntries) {
    const trimmedObs = obs.trim();
    if (!trimmedObs) {
      return 'Every checked citation requires a non-empty observation.';
    }
    if (trimmedObs.length > MAX_TEXT_LENGTH) {
      return `Each citation observation must be at most ${MAX_TEXT_LENGTH} characters.`;
    }
  }

  return null;
}

/**
 * Prefills an editable HandoffDraft from a validated investigation run's SLM draft.
 * Mints a fresh request_id UUID and restricts prefilled citations to findings currently
 * linked to the case. Never publishes automatically — the analyst retains full authority.
 */
export function buildHandoffDraftFromInvestigation(
  run: InvestigationRunView,
  caseFindings: FindingView[]
): HandoffDraft {
  const slm = run.draft;
  const linkedById = new Map(caseFindings.map((f) => [f.id, f]));

  if (!slm) {
    return createEmptyDraft();
  }

  // Assessment: applicability + grounded observations + hypotheses
  const assessmentParts: string[] = [];
  const cvePrefix = run.enrichment?.cve_id ? `${run.enrichment.cve_id} ` : '';
  assessmentParts.push(`${cvePrefix}SLM applicability assessment: ${slm.applicability}.`);

  if (slm.observations && slm.observations.length > 0) {
    assessmentParts.push(
      'Observations: ' +
        slm.observations
          .map((o) =>
            o.evidence_ids.length > 0 ? `${o.text} [${o.evidence_ids.join(', ')}]` : o.text
          )
          .join(' ')
    );
  }

  if (slm.hypotheses && slm.hypotheses.length > 0) {
    assessmentParts.push(
      'Hypotheses: ' +
        slm.hypotheses
          .map((h) =>
            h.evidence_ids.length > 0 ? `${h.text} [${h.evidence_ids.join(', ')}]` : h.text
          )
          .join(' ')
    );
  }

  // Confidence level & rationale
  const confidenceLevel: ConfidenceLevel =
    slm.applicability === 'unknown' ||
    run.status === 'needs_review' ||
    run.review_recommendation === 'insufficient_evidence'
      ? 'low'
      : 'medium';

  const rationaleParts: string[] = [];
  if (slm.evidence_ids.length > 0) {
    rationaleParts.push(`Grounded in investigation evidence: ${slm.evidence_ids.join(', ')}.`);
  } else {
    rationaleParts.push('Derived from AI investigation draft (verify against linked evidence).');
  }
  if (run.enrichment?.kev_status) {
    rationaleParts.push(`CISA KEV status: ${run.enrichment.kev_status}.`);
  }
  if (run.review_recommendation) {
    rationaleParts.push(`Router recommendation: ${run.review_recommendation}.`);
  }
  if (run.critique && run.critique.suggested_corrections.length > 0) {
    rationaleParts.push(
      `Reviewer notes: ${run.critique.suggested_corrections.join('; ')}.`
    );
  }

  // Next action
  const actionParts: string[] = [];
  if (slm.suggested_verification_actions && slm.suggested_verification_actions.length > 0) {
    actionParts.push(slm.suggested_verification_actions.join('; '));
  } else if (slm.missing.length > 0) {
    actionParts.push(`Verify missing local facts: ${slm.missing.join(', ')}.`);
  } else if (slm.unknowns && slm.unknowns.length > 0) {
    actionParts.push(`Investigate open unknowns: ${slm.unknowns.join('; ')}.`);
  } else {
    actionParts.push('Review cited advisories and confirm local asset impact.');
  }

  // Open questions: deduplicated missing + unknowns + critique gaps
  const questionSeen = new Set<string>();
  const openQuestions: string[] = [];
  const rawQuestions = [
    ...slm.missing.map((m) => `Missing local fact: ${m}`),
    ...(slm.unknowns ?? []),
    ...(run.critique?.gaps ?? [])
  ];
  for (const q of rawQuestions) {
    const cleaned = capText(q);
    if (cleaned && !questionSeen.has(cleaned) && openQuestions.length < MAX_OPEN_QUESTIONS) {
      questionSeen.add(cleaned);
      openQuestions.push(cleaned);
    }
  }

  // Map F1..Fn evidence IDs back to currently linked findings.
  // Prefer the worker-recorded enrichment.finding_map (ordered by observed_at ASC, id ASC
  // with pre-execution detached findings omitted); fall back to selected_finding_ids only
  // when finding_map is absent or empty.
  const rawFindingMap = run.enrichment?.finding_map;
  const hasFindingMap = rawFindingMap !== undefined && Object.keys(rawFindingMap).length > 0;

  const shortIdToFindingId = new Map<string, string>();
  const findingIdToShortIds = new Map<string, string[]>();

  if (hasFindingMap && rawFindingMap) {
    for (const [shortId, findingId] of Object.entries(rawFindingMap)) {
      const normalizedShort = shortId.trim();
      if (!normalizedShort || !findingId) continue;
      shortIdToFindingId.set(normalizedShort, findingId);
      const existing = findingIdToShortIds.get(findingId) ?? [];
      existing.push(normalizedShort);
      findingIdToShortIds.set(findingId, existing);
    }
  } else {
    run.selected_finding_ids.forEach((findingId, idx) => {
      const shortId = `F${idx + 1}`;
      shortIdToFindingId.set(shortId, findingId);
      const existing = findingIdToShortIds.get(findingId) ?? [];
      existing.push(shortId);
      findingIdToShortIds.set(findingId, existing);
    });
  }

  const allEvidenceIds = [
    ...slm.evidence_ids,
    ...(slm.observations ?? []).flatMap((o) => o.evidence_ids),
    ...(slm.hypotheses ?? []).flatMap((h) => h.evidence_ids)
  ];

  const candidateFindingIds: string[] = [];
  for (const eid of allEvidenceIds) {
    const normalized = eid.trim();
    const fid = shortIdToFindingId.get(normalized);
    if (fid && linkedById.has(fid) && !candidateFindingIds.includes(fid)) {
      candidateFindingIds.push(fid);
    }
  }

  // Fall back to any still-linked finding included in the investigation run
  if (candidateFindingIds.length === 0) {
    const fallbackPool = hasFindingMap && rawFindingMap
      ? [...Object.values(rawFindingMap), ...run.selected_finding_ids]
      : run.selected_finding_ids;
    for (const fid of fallbackPool) {
      if (linkedById.has(fid) && !candidateFindingIds.includes(fid)) {
        candidateFindingIds.push(fid);
      }
    }
  }

  const citations: Record<string, string> = {};
  for (const fid of candidateFindingIds.slice(0, MAX_CITATIONS)) {
    const shortIds = findingIdToShortIds.get(fid) ?? [];
    const matchedObs =
      shortIds.length > 0
        ? (slm.observations ?? []).filter((o) =>
            shortIds.some((sid) => o.evidence_ids.includes(sid))
          )
        : [];
    if (matchedObs.length > 0) {
      citations[fid] = capText(matchedObs.map((o) => o.text).join(' '));
    } else {
      const finding = linkedById.get(fid);
      citations[fid] = capText(
        `Referenced in investigation (${slm.applicability}): ${finding?.summary ?? 'verify finding details'}`
      );
    }
  }

  return {
    requestId: mintRequestId(),
    assessment: capText(assessmentParts.join('\n')),
    confidenceLevel,
    confidenceRationale: capText(rationaleParts.join(' ')),
    nextAction: capText(actionParts.join(' ')),
    openQuestions: openQuestions.length > 0 ? openQuestions : [''],
    citations
  };
}
