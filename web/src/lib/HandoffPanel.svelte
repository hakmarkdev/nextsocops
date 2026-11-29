<script lang="ts">
  import {
    acknowledgeHandoff,
    ApiClientError,
    getCurrentHandoff,
    getHandoffHistory,
    isAbortError,
    isSafeHttpsUrl,
    publishHandoff,
    type CaseDetailResponse,
    type HandoffRevisionView,
    type SessionInfo
  } from '#lib/api.ts';
  import {
    createEmptyDraft,
    handoffStateClasses,
    handoffStateLabel,
    MAX_CITATIONS,
    MAX_OPEN_QUESTIONS,
    recoverDraftOnConflict,
    validateDraftForPublish,
    type HandoffDraft
  } from '#lib/handoff-utils.ts';

  let {
    caseDetail,
    session,
    onMutated,
    importedDraft = null,
    onDraftImportConsumed
  }: {
    caseDetail: CaseDetailResponse;
    session: SessionInfo;
    onMutated: () => Promise<void>;
    importedDraft?: { id: number; draft: HandoffDraft } | null;
    onDraftImportConsumed?: () => void;
  } = $props();

  let currentHandoff = $state<HandoffRevisionView | null>(null);
  let history = $state<HandoffRevisionView[]>([]);
  let nextBeforeRevision = $state<number | null>(null);
  let loading = $state(true);
  let loadingMoreHistory = $state(false);
  let showHistory = $state(false);
  let showPublishForm = $state(false);
  let submitting = $state(false);
  let error = $state<string | null>(null);
  let conflictNotice = $state<string | null>(null);
  let successNotice = $state<string | null>(null);

  let draft = $state<HandoffDraft>(createEmptyDraft());
  let publishFormEl = $state<HTMLFormElement | null>(null);

  let isAnalyst = $derived(session.role === 'analyst');
  let canPublish = $derived(
    isAnalyst && caseDetail.status === 'open' && caseDetail.current_assignee_id !== null
  );
  let canAcknowledge = $derived(
    currentHandoff !== null &&
      caseDetail.status === 'open' &&
      currentHandoff.recipient_id === session.member_id &&
      currentHandoff.state === 'awaiting_acknowledgment'
  );

  let linkedFindingIds = $derived(new Set(caseDetail.findings.map((f) => f.id)));
  let checkedCitationCount = $derived(Object.keys(draft.citations).length);
  let detachedCitationIds = $derived(
    Object.keys(draft.citations).filter((id) => !linkedFindingIds.has(id))
  );

  let handoffSeq = 0;
  let handoffAbortController: AbortController | null = null;
  let historyMoreAbortController: AbortController | null = null;
  let activeLoadPromise: Promise<void> | null = null;
  let lastLoadedKey = '';
  let lastImportedId = 0;

  function mergeHistoryRevisions(
    existing: HandoffRevisionView[],
    incoming: HandoffRevisionView[]
  ): HandoffRevisionView[] {
    const seen = new Set(existing.map((r) => r.revision));
    const merged = [...existing];
    for (const item of incoming) {
      if (!seen.has(item.revision)) {
        seen.add(item.revision);
        merged.push(item);
      }
    }
    return merged;
  }

  async function loadHandoffData(appendHistory = false, preserveError = false) {
    if (appendHistory) {
      if (loadingMoreHistory || loading || nextBeforeRevision === null) return;
      historyMoreAbortController?.abort();
      const controller = new AbortController();
      historyMoreAbortController = controller;
      loadingMoreHistory = true;
      if (!preserveError) {
        error = null;
      }
      try {
        const hist = await getHandoffHistory(caseDetail.id, nextBeforeRevision, {
          signal: controller.signal
        });
        if (controller.signal.aborted) return;
        history = mergeHistoryRevisions(history, hist.items);
        nextBeforeRevision = hist.next_before_revision;
      } catch (err) {
        if (isAbortError(err)) return;
        if (!preserveError) {
          error = err instanceof ApiClientError ? err.message : 'Failed to load older revisions';
        }
      } finally {
        if (!controller.signal.aborted) {
          loadingMoreHistory = false;
        }
      }
      return;
    }

    handoffAbortController?.abort();
    historyMoreAbortController?.abort();
    const controller = new AbortController();
    handoffAbortController = controller;
    const seq = ++handoffSeq;
    lastLoadedKey = `${caseDetail.id}:${caseDetail.updated_at}`;

    loading = true;
    loadingMoreHistory = false;
    if (!preserveError) {
      error = null;
    }

    const run = (async () => {
      try {
        const [cur, hist] = await Promise.all([
          getCurrentHandoff(caseDetail.id, { signal: controller.signal }),
          getHandoffHistory(caseDetail.id, undefined, { signal: controller.signal })
        ]);
        if (seq !== handoffSeq) return;
        currentHandoff = cur;
        history = mergeHistoryRevisions([], hist.items);
        nextBeforeRevision = hist.next_before_revision;
      } catch (err) {
        if (isAbortError(err) || seq !== handoffSeq) return;
        if (!preserveError) {
          error = err instanceof ApiClientError ? err.message : 'Failed to load handoff';
        }
      } finally {
        if (seq === handoffSeq) {
          loading = false;
          activeLoadPromise = null;
        }
      }
    })();

    activeLoadPromise = run;
    await run;
  }

  $effect(() => {
    const _id = caseDetail.id;
    const _updated = caseDetail.updated_at;
    const key = `${_id}:${_updated}`;
    if (_id && _updated && key !== lastLoadedKey) {
      void loadHandoffData(false);
    }
  });

  $effect(() => {
    return () => {
      handoffAbortController?.abort();
      historyMoreAbortController?.abort();
    };
  });

  $effect(() => {
    if (importedDraft && importedDraft.id !== lastImportedId && isAnalyst && caseDetail.status === 'open') {
      lastImportedId = importedDraft.id;
      draft = {
        ...importedDraft.draft,
        openQuestions: [...importedDraft.draft.openQuestions],
        citations: { ...importedDraft.draft.citations }
      };
      showPublishForm = true;
      error = null;
      conflictNotice = null;
      successNotice =
        'Editable handoff draft populated from AI investigation — review, edit, and verify citations before publishing.';
      onDraftImportConsumed?.();
      queueMicrotask(() => {
        publishFormEl?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      });
    }
  });

  function toggleCitation(findingId: string, checked: boolean) {
    if (checked) {
      if (!(findingId in draft.citations) && Object.keys(draft.citations).length >= MAX_CITATIONS) {
        return;
      }
      draft.citations = { ...draft.citations, [findingId]: draft.citations[findingId] ?? '' };
    } else {
      const next = { ...draft.citations };
      delete next[findingId];
      draft.citations = next;
    }
  }

  function removeDetachedCitation(findingId: string) {
    const next = { ...draft.citations };
    delete next[findingId];
    draft.citations = next;
  }

  function removeAllDetachedCitations() {
    const next: Record<string, string> = {};
    for (const [id, obs] of Object.entries(draft.citations)) {
      if (linkedFindingIds.has(id)) {
        next[id] = obs;
      }
    }
    draft.citations = next;
  }

  function updateCitationObservation(findingId: string, value: string) {
    draft.citations = { ...draft.citations, [findingId]: value };
  }

  function addOpenQuestion() {
    if (draft.openQuestions.length < MAX_OPEN_QUESTIONS) {
      draft.openQuestions = [...draft.openQuestions, ''];
    }
  }

  function removeOpenQuestion(index: number) {
    draft.openQuestions = draft.openQuestions.filter((_, i) => i !== index);
  }

  async function refreshAfterMutation() {
    await onMutated();
    const key = `${caseDetail.id}:${caseDetail.updated_at}`;
    if (key === lastLoadedKey && activeLoadPromise) {
      await activeLoadPromise;
    } else {
      await loadHandoffData(false);
    }
  }

  async function handlePublish(e: SubmitEvent) {
    e.preventDefault();
    conflictNotice = null;
    successNotice = null;
    error = null;

    if (!caseDetail.current_assignee_id) {
      error = 'Assign the case to an active teammate before publishing a handoff.';
      return;
    }

    const validationErr = validateDraftForPublish(draft, linkedFindingIds);
    if (validationErr) {
      error = validationErr;
      return;
    }

    submitting = true;
    try {
      const citations = Object.entries(draft.citations).map(([finding_id, observation]) => ({
        finding_id,
        observation: observation.trim()
      }));

      const published = await publishHandoff(caseDetail.id, {
        request_id: draft.requestId,
        expected_revision: currentHandoff?.revision ?? 0,
        recipient_id: caseDetail.current_assignee_id,
        assessment: draft.assessment.trim(),
        confidence_level: draft.confidenceLevel,
        confidence_rationale: draft.confidenceRationale.trim(),
        next_action: draft.nextAction.trim(),
        open_questions: draft.openQuestions.map((q) => q.trim()).filter(Boolean),
        citations
      });

      draft = createEmptyDraft();
      showPublishForm = false;
      successNotice = `Published handoff revision ${published.revision}.`;
      await refreshAfterMutation();
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 409) {
        // Preserve the analyst's draft and mint a fresh request_id UUID before retry
        draft = recoverDraftOnConflict(draft);
        await refreshAfterMutation();
        conflictNotice =
          'Case state changed while you were editing (conflict: ' +
          err.code +
          '). Your draft was preserved and reloaded with the latest case state — review and resubmit.';
      } else {
        error = err instanceof ApiClientError ? err.message : 'Failed to publish handoff';
      }
    } finally {
      submitting = false;
    }
  }

  async function handleAcknowledge() {
    if (!currentHandoff) return;
    submitting = true;
    error = null;
    successNotice = null;
    try {
      const receipt = await acknowledgeHandoff(caseDetail.id, currentHandoff.revision);
      successNotice = `Acknowledged revision ${receipt.revision}.`;
      await refreshAfterMutation();
    } catch (err) {
      error = err instanceof ApiClientError ? err.message : 'Failed to acknowledge handoff';
      await loadHandoffData(false, true);
    } finally {
      submitting = false;
    }
  }
</script>

<section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-5">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h2 class="text-base font-semibold text-white">Shift Handoff</h2>
      <p class="text-xs text-slate-400">
        Cited analyst assessment, unresolved questions, and revision acknowledgment receipts.
      </p>
    </div>
    <div class="flex flex-wrap items-center gap-2">
      {#if history.length > 0}
        <button
          type="button"
          aria-expanded={showHistory}
          onclick={() => (showHistory = !showHistory)}
          class="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
        >
          {showHistory ? 'Hide history' : `History (${history.length})`}
        </button>
      {/if}
      {#if isAnalyst}
        <button
          type="button"
          disabled={!canPublish && !showPublishForm}
          onclick={() => (showPublishForm = !showPublishForm)}
          class="rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-40"
        >
          {showPublishForm
            ? 'Close draft'
            : currentHandoff
              ? 'Publish new revision'
              : 'Publish handoff'}
        </button>
      {/if}
    </div>
  </div>

  {#if isAnalyst && caseDetail.status === 'open' && !caseDetail.current_assignee_id}
    <p class="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
      Assign this case to an active teammate above before publishing a handoff.
    </p>
  {/if}

  {#if conflictNotice}
    <div
      role="alert"
      class="rounded-md border border-amber-500/50 bg-amber-500/15 px-4 py-3 text-sm text-amber-100"
    >
      {conflictNotice}
    </div>
  {/if}
  {#if error}
    <div
      role="alert"
      class="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
    >
      {error}
    </div>
  {/if}
  {#if successNotice}
    <div
      role="status"
      class="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200"
    >
      {successNotice}
    </div>
  {/if}

  {#if loading && !currentHandoff}
    <p class="text-sm text-slate-400">Loading handoff…</p>
  {:else if currentHandoff}
    <article class="space-y-4 rounded-lg border border-slate-800 bg-slate-950/70 p-4">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div class="space-y-0.5 text-xs text-slate-400">
          <div class="flex flex-wrap items-center gap-2">
            <span class="text-sm font-semibold text-white">Revision {currentHandoff.revision}</span>
            <span
              class="rounded-full border px-2.5 py-0.5 text-xs font-medium {handoffStateClasses(
                currentHandoff.state
              )}"
            >
              {handoffStateLabel(currentHandoff.state)}
            </span>
            <span class="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 uppercase text-slate-300">
              Confidence: {currentHandoff.confidence_level}
            </span>
          </div>
          <p>
            From <span class="text-slate-200">{currentHandoff.author_name}</span> to
            <span class="text-slate-200">{currentHandoff.recipient_name}</span> · Published
            {new Date(currentHandoff.published_at).toLocaleString()}
          </p>
        </div>

        {#if canAcknowledge}
          <button
            type="button"
            disabled={submitting}
            onclick={handleAcknowledge}
            class="rounded-md bg-sky-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-sky-500 disabled:opacity-50"
          >
            Acknowledge revision {currentHandoff.revision}
          </button>
        {/if}
      </div>

      {#if currentHandoff.acknowledged_at}
        <p class="rounded border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-200">
          Acknowledged by {currentHandoff.acknowledged_by_name ?? currentHandoff.acknowledged_by} on
          {new Date(currentHandoff.acknowledged_at).toLocaleString()}
        </p>
      {/if}

      <div class="grid gap-4 md:grid-cols-2">
        <div class="space-y-1">
          <h3 class="text-xs font-semibold uppercase tracking-wide text-slate-400">Assessment</h3>
          <p class="whitespace-pre-wrap text-sm text-slate-100">{currentHandoff.assessment}</p>
        </div>
        <div class="space-y-1">
          <h3 class="text-xs font-semibold uppercase tracking-wide text-slate-400">Next Action</h3>
          <p class="whitespace-pre-wrap text-sm text-slate-100">{currentHandoff.next_action}</p>
        </div>
      </div>

      <div class="space-y-1">
        <h3 class="text-xs font-semibold uppercase tracking-wide text-slate-400">
          Confidence Rationale
        </h3>
        <p class="whitespace-pre-wrap text-sm text-slate-200">
          {currentHandoff.confidence_rationale}
        </p>
      </div>

      {#if currentHandoff.open_questions.length > 0}
        <div class="space-y-1">
          <h3 class="text-xs font-semibold uppercase tracking-wide text-slate-400">
            Open Questions
          </h3>
          <ul class="list-disc space-y-1 pl-5 text-sm text-slate-200">
            {#each currentHandoff.open_questions as q, idx (idx)}
              <li class="whitespace-pre-wrap">{q}</li>
            {/each}
          </ul>
        </div>
      {/if}

      <div class="space-y-2">
        <h3 class="text-xs font-semibold uppercase tracking-wide text-slate-400">
          Cited Findings ({currentHandoff.citations.length})
        </h3>
        <ul class="space-y-2">
          {#each currentHandoff.citations as citation (citation.finding_id)}
            <li class="rounded-md border border-slate-800 bg-slate-900/70 p-3 text-xs">
              {#if citation.available}
                <div class="flex flex-wrap items-center gap-2 font-medium text-slate-200">
                  <span>{citation.source_label}</span>
                  {#if citation.cve_id}
                    <span class="rounded bg-indigo-500/20 px-1.5 py-0.5 font-mono text-indigo-300">
                      {citation.cve_id}
                    </span>
                  {/if}
                </div>
                {#if citation.summary}
                  <p class="mt-1 whitespace-pre-wrap text-slate-400">{citation.summary}</p>
                {/if}
                {#if citation.source_reference}
                  <p class="mt-1 text-xs text-slate-400">
                    Ref:
                    {#if isSafeHttpsUrl(citation.source_reference)}
                      <a
                        href={citation.source_reference}
                        target="_blank"
                        rel="noopener noreferrer"
                        class="text-sky-400 underline"
                      >
                        {citation.source_reference}
                      </a>
                    {:else}
                      <span>{citation.source_reference}</span>
                    {/if}
                  </p>
                {/if}
              {:else}
                <p class="italic text-amber-300">
                  Cited finding unavailable (detached or inaccessible).
                </p>
              {/if}
              <p class="mt-1.5 whitespace-pre-wrap text-slate-100">
                <span class="font-semibold text-slate-300">Observation:</span>
                {citation.observation}
              </p>
            </li>
          {/each}
        </ul>
      </div>
    </article>
  {:else}
    <p class="text-sm text-slate-400">No handoff published for this case yet.</p>
  {/if}

  {#if showPublishForm && isAnalyst && caseDetail.status === 'open'}
    <form
      bind:this={publishFormEl}
      onsubmit={handlePublish}
      class="space-y-4 rounded-lg border border-emerald-500/30 bg-slate-950/80 p-4"
    >
      <div class="flex items-center justify-between">
        <h3 class="text-sm font-semibold text-white">
          Draft Revision {(currentHandoff?.revision ?? 0) + 1} for
          {caseDetail.current_assignee_name ?? 'Unassigned (assign before publishing)'}
        </h3>
        <span class="font-mono text-[11px] text-slate-500">req: {draft.requestId.slice(0, 8)}</span>
      </div>

      <div>
        <label for="h-assessment" class="block text-xs font-medium text-slate-300">Assessment</label>
        <textarea
          id="h-assessment"
          rows="3"
          required
          maxlength="2000"
          bind:value={draft.assessment}
          class="mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
        ></textarea>
      </div>

      <div class="grid gap-3 sm:grid-cols-3">
        <div>
          <label for="h-conf" class="block text-xs font-medium text-slate-300">Confidence</label>
          <select
            id="h-conf"
            bind:value={draft.confidenceLevel}
            class="mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
          >
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
          </select>
        </div>
        <div class="sm:col-span-2">
          <label for="h-rationale" class="block text-xs font-medium text-slate-300">
            Confidence rationale
          </label>
          <input
            id="h-rationale"
            type="text"
            required
            maxlength="2000"
            bind:value={draft.confidenceRationale}
            class="mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
          />
        </div>
      </div>

      <div>
        <label for="h-next" class="block text-xs font-medium text-slate-300">Next action</label>
        <textarea
          id="h-next"
          rows="2"
          required
          maxlength="2000"
          bind:value={draft.nextAction}
          class="mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
        ></textarea>
      </div>

      <div class="space-y-2">
        <div class="flex items-center justify-between">
          <span class="text-xs font-medium text-slate-300">
            Open questions ({draft.openQuestions.filter((q) => q.trim().length > 0).length} / {MAX_OPEN_QUESTIONS})
          </span>
          <button
            type="button"
            disabled={draft.openQuestions.length >= MAX_OPEN_QUESTIONS}
            onclick={addOpenQuestion}
            class="text-xs text-emerald-400 hover:underline disabled:opacity-40"
          >
            + Add question
          </button>
        </div>
        {#each draft.openQuestions as _, idx (idx)}
          <div class="flex gap-2">
            <input
              type="text"
              aria-label={`Open question ${idx + 1}`}
              maxlength="2000"
              bind:value={draft.openQuestions[idx]}
              placeholder="Unresolved question for the receiving analyst"
              class="flex-1 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white"
            />
            <button
              type="button"
              onclick={() => removeOpenQuestion(idx)}
              class="rounded border border-slate-700 px-2 text-xs text-slate-400 hover:text-rose-300"
            >
              Remove
            </button>
          </div>
        {/each}
      </div>

      <div class="space-y-2">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <span class="block text-xs font-medium text-slate-300">
            Citations (select 1–{MAX_CITATIONS} linked findings and record your observation)
          </span>
          <span class="text-xs text-slate-400">
            {checkedCitationCount} / {MAX_CITATIONS} selected
          </span>
        </div>

        {#if detachedCitationIds.length > 0}
          <div
            role="alert"
            class="space-y-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-200"
          >
            <div class="flex flex-wrap items-center justify-between gap-2">
              <span class="font-semibold">
                Detached finding citation(s) detected — remove before publishing:
              </span>
              {#if detachedCitationIds.length > 1}
                <button
                  type="button"
                  onclick={removeAllDetachedCitations}
                  class="rounded border border-amber-400/50 px-2 py-0.5 text-amber-100 hover:bg-amber-500/20"
                >
                  Remove all detached
                </button>
              {/if}
            </div>
            <ul class="space-y-1.5">
              {#each detachedCitationIds as detachedId (detachedId)}
                <li class="flex flex-wrap items-center justify-between gap-2 rounded bg-slate-950/60 px-2.5 py-1.5">
                  <div class="min-w-0 flex-1">
                    <span class="font-mono text-amber-300">{detachedId}</span>
                    {#if draft.citations[detachedId]?.trim()}
                      <p class="mt-0.5 whitespace-pre-wrap text-slate-300">
                        {draft.citations[detachedId]}
                      </p>
                    {/if}
                  </div>
                  <button
                    type="button"
                    onclick={() => removeDetachedCitation(detachedId)}
                    class="rounded border border-amber-400/40 px-2 py-0.5 text-amber-100 hover:bg-amber-500/20"
                  >
                    Remove
                  </button>
                </li>
              {/each}
            </ul>
          </div>
        {/if}

        {#if caseDetail.findings.length === 0}
          <p class="text-xs text-amber-300">Link at least one finding above before publishing.</p>
        {:else}
          <div class="space-y-2">
            {#each caseDetail.findings as f (f.id)}
              {@const checked = f.id in draft.citations}
              {@const atCitationCap = !checked && checkedCitationCount >= MAX_CITATIONS}
              <div class="rounded border border-slate-800 bg-slate-900/60 p-3">
                <label class="flex items-center gap-2 text-xs font-medium text-slate-200">
                  <input
                    type="checkbox"
                    {checked}
                    disabled={atCitationCap}
                    onchange={(e) => toggleCitation(f.id, e.currentTarget.checked)}
                  />
                  <span>{f.source_label}: {f.summary.slice(0, 90)}</span>
                </label>
                {#if checked}
                  <textarea
                    rows="2"
                    required
                    maxlength="2000"
                    aria-label={`Observation for ${f.source_label}`}
                    value={draft.citations[f.id]}
                    oninput={(e) => updateCitationObservation(f.id, e.currentTarget.value)}
                    placeholder="What does this finding support in your assessment?"
                    class="mt-2 w-full rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-white"
                  ></textarea>
                {/if}
              </div>
            {/each}
          </div>
        {/if}
      </div>

      <div class="flex justify-end gap-2">
        <button
          type="button"
          onclick={() => (showPublishForm = false)}
          class="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
        >
          Cancel
        </button>
        <button
          type="submit"
          disabled={submitting || loading || !caseDetail.current_assignee_id || detachedCitationIds.length > 0}
          class="rounded-md bg-emerald-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
        >
          {submitting ? 'Publishing…' : 'Publish handoff'}
        </button>
      </div>
    </form>
  {/if}

  {#if showHistory && history.length > 0}
    <div class="space-y-2 border-t border-slate-800 pt-4">
      <h3 class="text-xs font-semibold uppercase tracking-wide text-slate-400">Revision History</h3>
      <ul class="space-y-2">
        {#each history as rev (rev.revision)}
          <li class="rounded-md border border-slate-800 bg-slate-950/50 p-3 text-xs">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex flex-wrap items-center gap-2">
                <span class="font-semibold text-slate-200">
                  Rev {rev.revision} · {rev.author_name} → {rev.recipient_name}
                </span>
                <span
                  class="rounded-full border px-2 py-0.5 text-[11px] font-medium {handoffStateClasses(
                    rev.state
                  )}"
                >
                  {handoffStateLabel(rev.state)}
                </span>
                <span class="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 uppercase text-slate-300">
                  {rev.confidence_level}
                </span>
              </div>
              <span class="text-slate-500">{new Date(rev.published_at).toLocaleString()}</span>
            </div>
            <p class="mt-1.5 whitespace-pre-wrap text-slate-300">{rev.assessment}</p>
            {#if rev.acknowledged_at}
              <p class="mt-1 text-emerald-300">
                Acknowledged by {rev.acknowledged_by_name ?? rev.acknowledged_by} at
                {new Date(rev.acknowledged_at).toLocaleString()}
              </p>
            {/if}

            <details class="mt-2 rounded border border-slate-800/80 bg-slate-900/40 p-2.5">
              <summary class="cursor-pointer select-none font-medium text-slate-300 hover:text-white">
                Revision {rev.revision} details ({rev.citations.length} citations, {rev.open_questions.length} open questions)
              </summary>
              <div class="mt-2 space-y-2 text-slate-300">
                <div>
                  <span class="font-semibold text-slate-400">Confidence rationale:</span>
                  <p class="mt-0.5 whitespace-pre-wrap">{rev.confidence_rationale}</p>
                </div>
                <div>
                  <span class="font-semibold text-slate-400">Next action:</span>
                  <p class="mt-0.5 whitespace-pre-wrap">{rev.next_action}</p>
                </div>
                {#if rev.open_questions.length > 0}
                  <div>
                    <span class="font-semibold text-slate-400">Open questions:</span>
                    <ul class="mt-0.5 list-disc space-y-0.5 pl-5">
                      {#each rev.open_questions as q, qIdx (qIdx)}
                        <li class="whitespace-pre-wrap">{q}</li>
                      {/each}
                    </ul>
                  </div>
                {/if}
                <div>
                  <span class="font-semibold text-slate-400">Cited findings:</span>
                  <ul class="mt-1 space-y-1.5">
                    {#each rev.citations as citation (citation.finding_id)}
                      <li class="rounded border border-slate-800 bg-slate-950/60 p-2">
                        {#if citation.available}
                          <div class="flex flex-wrap items-center gap-1.5 font-medium text-slate-200">
                            <span>{citation.source_label}</span>
                            {#if citation.cve_id}
                              <span class="rounded bg-indigo-500/20 px-1 py-0.5 font-mono text-[11px] text-indigo-300">
                                {citation.cve_id}
                              </span>
                            {/if}
                          </div>
                          {#if citation.source_reference}
                            <p class="mt-0.5 text-slate-400">
                              Ref:
                              {#if isSafeHttpsUrl(citation.source_reference)}
                                <a
                                  href={citation.source_reference}
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  class="text-sky-400 underline"
                                >
                                  {citation.source_reference}
                                </a>
                              {:else}
                                <span>{citation.source_reference}</span>
                              {/if}
                            </p>
                          {/if}
                        {:else}
                          <p class="italic text-amber-300">
                            Cited finding unavailable (detached or inaccessible).
                          </p>
                        {/if}
                        <p class="mt-1 whitespace-pre-wrap text-slate-200">
                          <span class="font-semibold text-slate-400">Observation:</span>
                          {citation.observation}
                        </p>
                      </li>
                    {/each}
                  </ul>
                </div>
              </div>
            </details>
          </li>
        {/each}
      </ul>
      {#if nextBeforeRevision !== null}
        <button
          type="button"
          disabled={loadingMoreHistory || loading}
          onclick={() => loadHandoffData(true)}
          class="rounded border border-slate-700 px-3 py-1 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-50"
        >
          {loadingMoreHistory ? 'Loading older revisions…' : 'Load older revisions'}
        </button>
      {/if}
    </div>
  {/if}
</section>
