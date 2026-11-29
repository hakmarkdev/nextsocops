<script lang="ts">
  import { tick } from 'svelte';
  import {
    ApiClientError,
    buildPublicQueryPreview,
    getInvestigation,
    INVESTIGATION_PRODUCTS,
    INVESTIGATION_TOPICS,
    isAbortError,
    isSafeHttpsUrl,
    listInvestigations,
    mintRequestId,
    startInvestigation,
    type CaseDetailResponse,
    type InvestigationRunView,
    type SessionInfo
  } from '#lib/api.ts';

  const MAX_INVESTIGATION_FINDINGS = 20;

  let {
    caseDetail,
    session,
    onUseDraftInHandoff
  }: {
    caseDetail: CaseDetailResponse;
    session: SessionInfo;
    onUseDraftInHandoff?: (run: InvestigationRunView) => void;
  } = $props();

  let runs = $state<InvestigationRunView[]>([]);
  let selectedRunId = $state<string | null>(null);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let showApprovalModal = $state(false);
  let modalError = $state<string | null>(null);
  let submitting = $state(false);
  let pollStopped = $state(false);

  // Query form state (with stable request_id per input state for idempotent replay)
  let draftRequestId = $state<string>(mintRequestId());
  let cveId = $state('');
  let topicId = $state('');
  let productSlug = $state('');
  let selectedFindingIds = $state<string[]>([]);
  let requestDeeperReview = $state(false);

  let runTriggerEl = $state<HTMLButtonElement | null>(null);
  let cveInputEl = $state<HTMLInputElement | null>(null);

  let isAnalyst = $derived(session.role === 'analyst');
  let canStart = $derived(
    isAnalyst && caseDetail.status === 'open' && caseDetail.findings.length > 0
  );

  let queryPreview = $derived(
    buildPublicQueryPreview({
      cve_id: cveId || null,
      topic_id: topicId || null,
      product_slug: productSlug || null
    })
  );

  let selectedRun = $derived(runs.find((r) => r.id === selectedRunId) ?? runs[0] ?? null);
  let activeRunIds = $derived(
    runs.filter((r) => r.status === 'queued' || r.status === 'running').map((r) => r.id)
  );
  let remainingFindingSlots = $derived(
    Math.max(0, MAX_INVESTIGATION_FINDINGS - selectedFindingIds.length)
  );

  let runsSeq = 0;
  let runsAbortController: AbortController | null = null;

  function rotateRequestId() {
    draftRequestId = mintRequestId();
  }

  async function openModal() {
    const firstCve = caseDetail.findings.find((f) => f.cve_id)?.cve_id ?? '';
    draftRequestId = mintRequestId();
    cveId = firstCve;
    topicId = firstCve ? '' : 'cve_applicability';
    productSlug = '';
    selectedFindingIds = caseDetail.findings.slice(0, MAX_INVESTIGATION_FINDINGS).map((f) => f.id);
    requestDeeperReview = false;
    modalError = null;
    showApprovalModal = true;
    await tick();
    cveInputEl?.focus();
  }

  function closeModal() {
    showApprovalModal = false;
    modalError = null;
    runTriggerEl?.focus();
  }

  function handleWindowKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape' && showApprovalModal && !submitting) {
      e.preventDefault();
      closeModal();
    }
  }

  async function refreshRuns() {
    runsAbortController?.abort();
    const controller = new AbortController();
    runsAbortController = controller;
    const seq = ++runsSeq;
    pollStopped = false;

    try {
      const fetched = await listInvestigations(caseDetail.id, { signal: controller.signal });
      if (seq !== runsSeq) return;
      runs = fetched;
      error = null;
      if (selectedRunId && !fetched.some((r) => r.id === selectedRunId)) {
        selectedRunId = fetched[0]?.id ?? null;
      }
    } catch (err) {
      if (isAbortError(err) || seq !== runsSeq) return;
      error = err instanceof ApiClientError ? err.message : 'Failed to load investigations';
      if (err instanceof ApiClientError && (err.status === 401 || err.status === 403 || err.status === 404)) {
        pollStopped = true;
      }
    } finally {
      if (seq === runsSeq) {
        loading = false;
      }
    }
  }

  $effect(() => {
    const _id = caseDetail.id;
    if (_id) {
      void refreshRuns();
    }
    return () => {
      runsAbortController?.abort();
    };
  });

  // Chained setTimeout polling via GET /api/cases/{id}/investigations/{run_id} for all active runs
  $effect(() => {
    const idsToPoll = activeRunIds;
    const caseIdSnapshot = caseDetail.id;
    if (idsToPoll.length === 0 || pollStopped) return;

    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let pollController: AbortController | null = null;

    const pollOnce = async () => {
      if (cancelled) return;
      pollController = new AbortController();
      try {
        const updated = await Promise.all(
          idsToPoll.map((runId) =>
            getInvestigation(caseIdSnapshot, runId, { signal: pollController!.signal })
          )
        );
        if (cancelled) return;
        const byId = new Map(updated.map((u) => [u.id, u]));
        runs = runs.map((existing) => byId.get(existing.id) ?? existing);
        error = null;

        const stillActive = updated.some((u) => u.status === 'queued' || u.status === 'running');
        if (stillActive && !cancelled) {
          timer = setTimeout(() => {
            void pollOnce();
          }, 2000);
        }
      } catch (err) {
        if (cancelled || isAbortError(err)) return;
        error = err instanceof ApiClientError ? err.message : 'Failed to poll investigation status';
        if (err instanceof ApiClientError && (err.status === 401 || err.status === 403 || err.status === 404)) {
          pollStopped = true;
          return;
        }
        timer = setTimeout(() => {
          void pollOnce();
        }, 2000);
      }
    };

    timer = setTimeout(() => {
      void pollOnce();
    }, 2000);

    return () => {
      cancelled = true;
      if (timer !== null) clearTimeout(timer);
      pollController?.abort();
    };
  });

  function toggleFinding(id: string, checked: boolean) {
    if (checked) {
      if (selectedFindingIds.includes(id)) return;
      if (selectedFindingIds.length >= MAX_INVESTIGATION_FINDINGS) {
        modalError = `At most ${MAX_INVESTIGATION_FINDINGS} findings can be selected per run.`;
        return;
      }
      selectedFindingIds = [...selectedFindingIds, id];
    } else {
      selectedFindingIds = selectedFindingIds.filter((x) => x !== id);
    }
    modalError = null;
    rotateRequestId();
  }

  async function handleApproveAndStart(e: SubmitEvent) {
    e.preventDefault();
    modalError = null;

    if (!queryPreview) {
      modalError = 'Enter a valid CVE-YYYY-NNNN ID or select both a controlled product and topic.';
      return;
    }
    if (selectedFindingIds.length === 0) {
      modalError = 'Select at least 1 linked finding to include.';
      return;
    }
    if (selectedFindingIds.length > MAX_INVESTIGATION_FINDINGS) {
      modalError = `At most ${MAX_INVESTIGATION_FINDINGS} findings may be included per investigation.`;
      return;
    }

    submitting = true;
    try {
      const created = await startInvestigation(caseDetail.id, {
        request_id: draftRequestId,
        selected_finding_ids: selectedFindingIds,
        query_inputs: {
          cve_id: cveId.trim() || null,
          topic_id: topicId || null,
          product_slug: productSlug || null
        },
        approved_query: queryPreview,
        request_deeper_review: requestDeeperReview
      });
      showApprovalModal = false;
      selectedRunId = created.run_id;
      pollStopped = false;
      await refreshRuns();
    } catch (err) {
      if (err instanceof ApiClientError && err.status === 409) {
        // Rotate request_id on conflict so subsequent retries cannot collide with a different payload
        rotateRequestId();
      }
      modalError = err instanceof ApiClientError ? err.message : 'Failed to start investigation';
    } finally {
      submitting = false;
    }
  }

  function kevBadgeClasses(status?: string): string {
    switch (status) {
      case 'listed':
        return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
      case 'not_listed_as_of_check':
        return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
      default:
        return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
    }
  }

  function stageOutcomeClasses(outcome: string): string {
    if (outcome === 'ok') {
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
    }
    if (outcome.startsWith('skipped')) {
      return 'bg-slate-800 text-slate-300 border-slate-700';
    }
    if (outcome.includes('fallback') || outcome.includes('degraded') || outcome.includes('disabled')) {
      return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
    }
    return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
  }

  function claimStatusClasses(status: string): string {
    switch (status.toLowerCase()) {
      case 'supported':
        return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
      case 'conflicted':
        return 'bg-rose-500/15 text-rose-300 border-rose-500/40';
      default:
        return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
    }
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

<section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-5">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h2 class="text-base font-semibold text-white">AI-Assisted CVE Investigation</h2>
      <p class="text-xs text-slate-400">
        Advisory retrieval (Tavily + CISA KEV), local distil SLM extraction, and optional Gemini
        review. Output is advisory only — the analyst retains publication authority.
      </p>
    </div>
    <div class="flex flex-wrap items-center gap-2">
      {#if runs.length > 1}
        <div class="flex items-center gap-1.5 text-xs text-slate-300">
          <label for="inv-run-select" class="text-slate-400">Run</label>
          <select
            id="inv-run-select"
            value={selectedRun?.id ?? ''}
            onchange={(e) => (selectedRunId = e.currentTarget.value)}
            class="max-w-xs rounded-md border border-slate-700 bg-slate-950 px-2 py-1.5 text-xs text-slate-200"
          >
            {#each runs as run, idx (run.id)}
              <option value={run.id}>
                #{runs.length - idx} · {run.status} · {new Date(run.created_at).toLocaleString()}
              </option>
            {/each}
          </select>
        </div>
      {/if}
      {#if isAnalyst}
        <button
          type="button"
          bind:this={runTriggerEl}
          disabled={!canStart}
          onclick={openModal}
          class="rounded-md bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-40"
        >
          Run investigation
        </button>
      {/if}
    </div>
  </div>

  {#if error}
    <div
      role="alert"
      class="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
    >
      {error}
    </div>
  {/if}

  {#if loading && runs.length === 0}
    <p class="text-sm text-slate-400">Loading investigation runs…</p>
  {:else if !selectedRun}
    <p class="text-sm text-slate-400">
      No AI investigation runs yet. Link a finding and approve a public query to enrich this case.
    </p>
  {:else}
    {@const stageEntries = Object.entries(selectedRun.stage_outcomes ?? {})}
    <div class="space-y-4 rounded-lg border border-slate-800 bg-slate-950/70 p-4">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3 text-xs">
        <div class="flex flex-wrap items-center gap-2">
          <span class="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-semibold uppercase text-slate-200">
            {selectedRun.status}
          </span>
          <span class="text-slate-400">Stage: {selectedRun.stage}</span>
          {#if selectedRun.review_recommendation}
            <span class="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-sky-300">
              Router: {selectedRun.review_recommendation}
            </span>
          {/if}
          {#if selectedRun.model_version}
            <span class="font-mono text-slate-400">Model: {selectedRun.model_version}</span>
          {/if}
        </div>
        <span class="text-slate-500">{new Date(selectedRun.created_at).toLocaleString()}</span>
      </div>

      <p class="text-xs text-slate-300">
        <span class="font-semibold text-slate-400">Approved public query:</span>
        {selectedRun.approved_query}
      </p>

      {#if stageEntries.length > 0}
        <div class="flex flex-wrap items-center gap-1.5 text-xs">
          <span class="font-semibold text-slate-400">Stage outcomes:</span>
          {#each stageEntries as [stageName, outcome] (stageName)}
            <span class="rounded border px-2 py-0.5 font-mono text-[11px] {stageOutcomeClasses(outcome)}">
              {stageName}: {outcome}
            </span>
          {/each}
        </div>
      {/if}

      {#if selectedRun.status === 'needs_review'}
        <div
          role="status"
          class="rounded border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200"
        >
          Manual analyst review required
          {#if selectedRun.failure_reason}
            ({selectedRun.failure_reason})
          {:else if selectedRun.review_recommendation === 'insufficient_evidence'}
            (insufficient local or advisory evidence)
          {:else if selectedRun.stage_outcomes?.neon && selectedRun.stage_outcomes.neon !== 'ok'}
            (automated Neon critique unavailable: {selectedRun.stage_outcomes.neon})
          {/if}. Available sources, enrichment, and validated drafts remain visible below, and
          manual handoff publication stays available.
        </div>
      {:else if selectedRun.failure_reason}
        <div
          role="alert"
          class="rounded border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
        >
          Run failed ({selectedRun.failure_reason}). Any retrieved sources remain visible below,
          and manual handoff publication stays available.
        </div>
      {/if}

      {#if selectedRun.enrichment}
        {@const enrichment = selectedRun.enrichment}
        {@const affectedVersions = enrichment.affected_versions ?? []}
        {@const fixedVersions = enrichment.fixed_versions ?? []}
        {@const vendorMitigations = enrichment.vendor_mitigation ?? []}
        {@const disagreements = enrichment.disagreements ?? []}
        <div class="space-y-3 rounded border border-slate-800 bg-slate-900/60 p-3 text-xs">
          <div class="flex flex-wrap items-center gap-3">
            {#if enrichment.cve_id}
              <span class="font-mono font-semibold text-indigo-300">
                {enrichment.cve_id}
              </span>
            {/if}
            <span
              class="rounded-full border px-2.5 py-0.5 font-medium {kevBadgeClasses(
                enrichment.kev_status
              )}"
            >
              CISA KEV: {enrichment.kev_status ?? 'unverified'}
            </span>
            {#if enrichment.kev_date_added}
              <span class="text-slate-300">KEV added: {enrichment.kev_date_added}</span>
            {/if}
            {#if enrichment.kev_due_date}
              <span class="text-amber-200">KEV due: {enrichment.kev_due_date}</span>
            {/if}
            {#if enrichment.kev_checked_at}
              <span class="text-slate-400">
                KEV checked: {new Date(enrichment.kev_checked_at).toLocaleString()}
              </span>
            {/if}
            {#if enrichment.kev_source_url}
              {#if isSafeHttpsUrl(enrichment.kev_source_url)}
                <a
                  href={enrichment.kev_source_url}
                  target="_blank"
                  rel="noopener noreferrer"
                  class="text-sky-400 underline"
                >
                  KEV source
                </a>
              {:else}
                <span class="text-slate-400">KEV source: {enrichment.kev_source_url}</span>
              {/if}
            {/if}
            {#if enrichment.local_exploitation_note}
              <span class="text-slate-400">{enrichment.local_exploitation_note}</span>
            {/if}
          </div>

          {#if disagreements.length > 0}
            <div
              role="alert"
              class="space-y-1 rounded border border-amber-500/40 bg-amber-500/10 p-2.5 text-amber-200"
            >
              <span class="font-semibold text-amber-100">Source disagreements detected:</span>
              <ul class="list-disc space-y-1 pl-5">
                {#each disagreements as d, idx (idx)}
                  <li class="whitespace-pre-wrap">
                    {d.reason}{#if d.source_ids.length > 0}
                      {' '}<span class="font-mono text-amber-300">[{d.source_ids.join(', ')}]</span>
                    {/if}
                  </li>
                {/each}
              </ul>
            </div>
          {/if}

          {#if affectedVersions.length > 0 || fixedVersions.length > 0 || vendorMitigations.length > 0}
            <div class="grid gap-3 border-t border-slate-800/80 pt-2.5 md:grid-cols-3">
              {#if affectedVersions.length > 0}
                <div class="space-y-1">
                  <h4 class="font-semibold uppercase tracking-wide text-slate-400">
                    Affected Versions
                  </h4>
                  <ul class="space-y-1 text-slate-200">
                    {#each affectedVersions as item, idx (idx)}
                      <li class="rounded bg-slate-950/60 p-2">
                        <span class="rounded bg-slate-800 px-1 py-0.5 font-mono text-[11px] text-slate-300">
                          {item.source_id}
                        </span>
                        <span class="ml-1.5 whitespace-pre-wrap">{item.claim}</span>
                      </li>
                    {/each}
                  </ul>
                </div>
              {/if}

              {#if fixedVersions.length > 0}
                <div class="space-y-1">
                  <h4 class="font-semibold uppercase tracking-wide text-slate-400">
                    Fixed Versions
                  </h4>
                  <ul class="space-y-1 text-slate-200">
                    {#each fixedVersions as item, idx (idx)}
                      <li class="rounded bg-slate-950/60 p-2">
                        <span class="rounded bg-slate-800 px-1 py-0.5 font-mono text-[11px] text-slate-300">
                          {item.source_id}
                        </span>
                        <span class="ml-1.5 whitespace-pre-wrap">{item.claim}</span>
                      </li>
                    {/each}
                  </ul>
                </div>
              {/if}

              {#if vendorMitigations.length > 0}
                <div class="space-y-1">
                  <h4 class="font-semibold uppercase tracking-wide text-slate-400">
                    Vendor Mitigation
                  </h4>
                  <ul class="space-y-1 text-slate-200">
                    {#each vendorMitigations as item, idx (idx)}
                      <li class="rounded bg-slate-950/60 p-2">
                        <span class="rounded bg-slate-800 px-1 py-0.5 font-mono text-[11px] text-slate-300">
                          {item.source_id}
                        </span>
                        <span class="ml-1.5 whitespace-pre-wrap">{item.claim}</span>
                      </li>
                    {/each}
                  </ul>
                </div>
              {/if}
            </div>
          {/if}
        </div>
      {/if}

      <div class="grid gap-4 lg:grid-cols-2">
        {#if selectedRun.draft}
          <div class="space-y-2.5 rounded border border-slate-800 bg-slate-900/60 p-3.5 text-xs">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <h3 class="font-semibold uppercase tracking-wide text-slate-300">SLM Draft</h3>
              <div class="flex items-center gap-2">
                <span class="rounded bg-slate-800 px-2 py-0.5 font-mono uppercase text-slate-200">
                  {selectedRun.draft.applicability}
                </span>
                {#if isAnalyst && caseDetail.status === 'open' && onUseDraftInHandoff}
                  <button
                    type="button"
                    onclick={() => onUseDraftInHandoff(selectedRun)}
                    class="rounded border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1 text-[11px] font-medium text-emerald-200 hover:bg-emerald-500/25"
                  >
                    Use in handoff draft
                  </button>
                {/if}
              </div>
            </div>
            <p class="text-slate-300">
              <span class="font-semibold text-slate-400">Evidence IDs:</span>
              {selectedRun.draft.evidence_ids.join(', ') || 'None'}
            </p>
            {#if selectedRun.draft.missing.length > 0}
              <div>
                <span class="font-semibold text-amber-300">Missing local facts:</span>
                <ul class="mt-1 list-disc pl-5 text-amber-200">
                  {#each selectedRun.draft.missing as m, idx (idx)}
                    <li class="whitespace-pre-wrap">{m}</li>
                  {/each}
                </ul>
              </div>
            {/if}
            {#if selectedRun.draft.observations && selectedRun.draft.observations.length > 0}
              <div>
                <span class="font-semibold text-slate-400">Observations:</span>
                <ul class="mt-1 list-disc pl-5 text-slate-200">
                  {#each selectedRun.draft.observations as obs, idx (idx)}
                    <li class="whitespace-pre-wrap">
                      {obs.text}{#if obs.evidence_ids.length > 0} [{obs.evidence_ids.join(', ')}]{/if}
                    </li>
                  {/each}
                </ul>
              </div>
            {/if}
            {#if selectedRun.draft.hypotheses && selectedRun.draft.hypotheses.length > 0}
              <div>
                <span class="font-semibold text-slate-400">Hypotheses:</span>
                <ul class="mt-1 list-disc pl-5 text-slate-200">
                  {#each selectedRun.draft.hypotheses as hyp, idx (idx)}
                    <li class="whitespace-pre-wrap">
                      {hyp.text}{#if hyp.evidence_ids.length > 0} [{hyp.evidence_ids.join(', ')}]{/if}
                    </li>
                  {/each}
                </ul>
              </div>
            {/if}
            {#if selectedRun.draft.unknowns && selectedRun.draft.unknowns.length > 0}
              <div>
                <span class="font-semibold text-amber-300">Unknowns:</span>
                <ul class="mt-1 list-disc pl-5 text-amber-200">
                  {#each selectedRun.draft.unknowns as u, idx (idx)}
                    <li class="whitespace-pre-wrap">{u}</li>
                  {/each}
                </ul>
              </div>
            {/if}
            {#if selectedRun.draft.suggested_verification_actions && selectedRun.draft.suggested_verification_actions.length > 0}
              <div>
                <span class="font-semibold text-sky-300">Suggested verification actions:</span>
                <ul class="mt-1 list-disc pl-5 text-slate-200">
                  {#each selectedRun.draft.suggested_verification_actions as act, idx (idx)}
                    <li class="whitespace-pre-wrap">{act}</li>
                  {/each}
                </ul>
              </div>
            {/if}
          </div>
        {/if}

        {#if selectedRun.critique}
          <div class="space-y-2.5 rounded border border-sky-500/30 bg-slate-900/60 p-3.5 text-xs">
            <h3 class="font-semibold uppercase tracking-wide text-sky-300">Gemini 4 Neon Critique</h3>
            {#if selectedRun.critique.claims && selectedRun.critique.claims.length > 0}
              <div class="overflow-x-auto">
                <table class="w-full border-collapse text-left text-[11px]">
                  <thead>
                    <tr class="border-b border-slate-800 text-slate-400">
                      <th class="py-1 pr-2 font-semibold">Claim</th>
                      <th class="py-1 pr-2 font-semibold">Status</th>
                      <th class="py-1 pr-2 font-semibold">Supporting</th>
                      <th class="py-1 font-semibold">Conflicting</th>
                    </tr>
                  </thead>
                  <tbody class="divide-y divide-slate-800/70">
                    {#each selectedRun.critique.claims as claim, idx (claim.claim_id || idx)}
                      <tr>
                        <td class="py-1.5 pr-2 font-mono text-slate-200">{claim.claim_id}</td>
                        <td class="py-1.5 pr-2">
                          <span class="rounded border px-1.5 py-0.5 uppercase {claimStatusClasses(claim.status)}">
                            {claim.status}
                          </span>
                        </td>
                        <td class="py-1.5 pr-2 font-mono text-slate-300">
                          {claim.supporting_evidence_ids.join(', ') || '—'}
                        </td>
                        <td class="py-1.5 font-mono text-rose-300">
                          {claim.conflicting_evidence_ids.join(', ') || '—'}
                        </td>
                      </tr>
                    {/each}
                  </tbody>
                </table>
              </div>
            {/if}
            {#if selectedRun.critique.gaps.length > 0}
              <div>
                <span class="font-semibold text-slate-400">Gaps:</span>
                <ul class="mt-1 list-disc pl-5 text-slate-200">
                  {#each selectedRun.critique.gaps as g, idx (idx)}
                    <li class="whitespace-pre-wrap">{g}</li>
                  {/each}
                </ul>
              </div>
            {/if}
            {#if selectedRun.critique.suggested_corrections.length > 0}
              <div>
                <span class="font-semibold text-slate-400">Suggested corrections:</span>
                <ul class="mt-1 list-disc pl-5 text-slate-200">
                  {#each selectedRun.critique.suggested_corrections as sc, idx (idx)}
                    <li class="whitespace-pre-wrap">{sc}</li>
                  {/each}
                </ul>
              </div>
            {/if}
          </div>
        {/if}
      </div>

      {#if selectedRun.sources.length > 0}
        <div class="space-y-2">
          <h3 class="text-xs font-semibold uppercase tracking-wide text-slate-400">
            Retrieved Public Advisories ({selectedRun.sources.length})
          </h3>
          <ul class="space-y-2">
            {#each selectedRun.sources as src (src.source_id)}
              <li class="rounded border border-slate-800 bg-slate-900/50 p-3 text-xs">
                <div class="flex flex-wrap items-center justify-between gap-2">
                  <div class="flex items-center gap-2">
                    <span class="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-slate-200">
                      {src.source_id}
                    </span>
                    {#if isSafeHttpsUrl(src.url)}
                      <a
                        href={src.url}
                        target="_blank"
                        rel="noopener noreferrer"
                        class="font-medium text-sky-400 underline"
                      >
                        {src.title}
                      </a>
                    {:else}
                      <span class="font-medium text-slate-200">{src.title}</span>
                    {/if}
                  </div>
                  <div class="flex flex-wrap items-center gap-2 text-slate-500">
                    <span>{src.advisory_class}</span>
                    {#if src.retrieved_at}
                      <span>· Retrieved {new Date(src.retrieved_at).toLocaleString()}</span>
                    {/if}
                  </div>
                </div>
                <p class="mt-1 whitespace-pre-wrap text-slate-400">{src.excerpt}</p>
              </li>
            {/each}
          </ul>
        </div>
      {/if}
    </div>
  {/if}
</section>

{#if showApprovalModal}
  <div class="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="approve-query-title"
      class="max-h-[90vh] w-full max-w-lg overflow-y-auto rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-xl"
    >
      <div class="flex items-center justify-between gap-2">
        <h2 id="approve-query-title" class="text-lg font-semibold text-white">
          Approve Public Advisory Query
        </h2>
        <span class="font-mono text-[11px] text-slate-500">req: {draftRequestId.slice(0, 8)}</span>
      </div>
      <p class="mt-1 text-xs text-slate-400">
        Only the exact public query preview below is sent to Tavily. Internal IPs, hostnames, emails,
        and credentials are redacted before any external model call.
      </p>

      {#if modalError}
        <div
          role="alert"
          class="mt-3 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
        >
          {modalError}
        </div>
      {/if}

      <form onsubmit={handleApproveAndStart} class="mt-4 space-y-4">
        <div class="grid gap-3 sm:grid-cols-2">
          <div>
            <label for="inv-cve" class="block text-xs font-medium text-slate-300">
              Public CVE ID
            </label>
            <input
              id="inv-cve"
              bind:this={cveInputEl}
              type="text"
              bind:value={cveId}
              oninput={rotateRequestId}
              placeholder="CVE-2024-6387"
              class="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
            />
          </div>
          <div>
            <label for="inv-product" class="block text-xs font-medium text-slate-300">
              Product (controlled list)
            </label>
            <select
              id="inv-product"
              bind:value={productSlug}
              onchange={rotateRequestId}
              class="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
            >
              <option value="">None</option>
              {#each INVESTIGATION_PRODUCTS as prod (prod.slug)}
                <option value={prod.slug}>{prod.label}</option>
              {/each}
            </select>
          </div>
        </div>

        <div>
          <label for="inv-topic" class="block text-xs font-medium text-slate-300">
            Advisory topic (controlled list)
          </label>
          <select
            id="inv-topic"
            bind:value={topicId}
            onchange={rotateRequestId}
            class="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-white"
          >
            <option value="">Default CVE applicability</option>
            {#each INVESTIGATION_TOPICS as t (t.id)}
              <option value={t.id}>{t.label}</option>
            {/each}
          </select>
        </div>

        <div class="rounded border border-slate-700 bg-slate-950 p-3 text-xs">
          <span class="font-semibold text-slate-400">Exact outbound query preview:</span>
          <p class="mt-1 font-mono text-emerald-300">
            {queryPreview ?? 'Enter a valid CVE-YYYY-NNNN ID or select both product and topic.'}
          </p>
        </div>

        <div class="space-y-1.5">
          <div class="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span class="font-medium text-slate-300">
              Findings to include (1–{MAX_INVESTIGATION_FINDINGS})
            </span>
            <span class="text-slate-400">
              {selectedFindingIds.length} / {MAX_INVESTIGATION_FINDINGS} selected · {remainingFindingSlots} slots remaining
            </span>
          </div>
          {#if caseDetail.findings.length > MAX_INVESTIGATION_FINDINGS}
            <p class="text-[11px] text-amber-300">
              This case has {caseDetail.findings.length} linked findings; at most {MAX_INVESTIGATION_FINDINGS} can be sent per investigation run.
            </p>
          {/if}
          <div class="max-h-40 space-y-1.5 overflow-y-auto pr-1">
            {#each caseDetail.findings as f (f.id)}
              {@const checked = selectedFindingIds.includes(f.id)}
              {@const disabled = !checked && selectedFindingIds.length >= MAX_INVESTIGATION_FINDINGS}
              <label class="flex items-center gap-2 text-xs text-slate-200 {disabled ? 'opacity-50' : ''}">
                <input
                  type="checkbox"
                  {checked}
                  {disabled}
                  onchange={(e) => toggleFinding(f.id, e.currentTarget.checked)}
                />
                <span>{f.source_label}: {f.summary.slice(0, 70)}</span>
              </label>
            {/each}
          </div>
        </div>

        <label class="flex items-center gap-2 text-xs text-slate-300">
          <input
            type="checkbox"
            bind:checked={requestDeeperReview}
            onchange={rotateRequestId}
          />
          <span>Request deeper review (escalate to Gemini 4 Neon when enabled)</span>
        </label>

        <div class="flex justify-end gap-2 pt-2">
          <button
            type="button"
            disabled={submitting}
            onclick={closeModal}
            class="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-50"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting ||
              !queryPreview ||
              selectedFindingIds.length === 0 ||
              selectedFindingIds.length > MAX_INVESTIGATION_FINDINGS}
            class="rounded-md bg-indigo-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-40"
          >
            {submitting ? 'Submitting…' : 'Approve & run'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}
