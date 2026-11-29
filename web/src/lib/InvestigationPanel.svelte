<script lang="ts">
  import {
    ApiClientError,
    buildPublicQueryPreview,
    INVESTIGATION_PRODUCTS,
    INVESTIGATION_TOPICS,
    isSafeHttpsUrl,
    listInvestigations,
    mintRequestId,
    startInvestigation,
    type CaseDetailResponse,
    type InvestigationRunView,
    type SessionInfo
  } from '$lib/api';

  let {
    caseDetail,
    session
  }: {
    caseDetail: CaseDetailResponse;
    session: SessionInfo;
  } = $props();

  let runs = $state<InvestigationRunView[]>([]);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let showApprovalModal = $state(false);
  let submitting = $state(false);

  // Query form state
  let cveId = $state('');
  let topicId = $state('');
  let productSlug = $state('');
  let selectedFindingIds = $state<string[]>([]);
  let requestDeeperReview = $state(false);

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

  let activeRun = $derived(runs[0] ?? null);
  let isPolling = $derived(
    activeRun !== null && (activeRun.status === 'queued' || activeRun.status === 'running')
  );

  function openModal() {
    const firstCve = caseDetail.findings.find((f) => f.cve_id)?.cve_id ?? '';
    cveId = firstCve;
    topicId = firstCve ? '' : 'cve_applicability';
    productSlug = '';
    selectedFindingIds = caseDetail.findings.map((f) => f.id);
    requestDeeperReview = false;
    error = null;
    showApprovalModal = true;
  }

  async function refreshRuns() {
    try {
      runs = await listInvestigations(caseDetail.id);
    } catch (err) {
      error = err instanceof ApiClientError ? err.message : 'Failed to load investigations';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    const _id = caseDetail.id;
    if (_id) {
      void refreshRuns();
    }
  });

  $effect(() => {
    if (!isPolling) return;
    const timer = setInterval(() => {
      void refreshRuns();
    }, 2000);
    return () => clearInterval(timer);
  });

  function toggleFinding(id: string, checked: boolean) {
    if (checked) {
      if (!selectedFindingIds.includes(id)) {
        selectedFindingIds = [...selectedFindingIds, id];
      }
    } else {
      selectedFindingIds = selectedFindingIds.filter((x) => x !== id);
    }
  }

  async function handleApproveAndStart(e: SubmitEvent) {
    e.preventDefault();
    if (!queryPreview || selectedFindingIds.length === 0) return;
    submitting = true;
    error = null;
    try {
      await startInvestigation(caseDetail.id, {
        request_id: mintRequestId(),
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
      await refreshRuns();
    } catch (err) {
      error = err instanceof ApiClientError ? err.message : 'Failed to start investigation';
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
</script>

<section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-5">
  <div class="flex flex-wrap items-center justify-between gap-3">
    <div>
      <h2 class="text-base font-semibold text-white">AI-Assisted CVE Investigation</h2>
      <p class="text-xs text-slate-400">
        Advisory retrieval (Tavily + CISA KEV), local distil SLM extraction, and optional Gemini
        review. Output is advisory only — the analyst retains publication authority.
      </p>
    </div>
    {#if isAnalyst}
      <button
        type="button"
        disabled={!canStart}
        onclick={openModal}
        class="rounded-md bg-indigo-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-40"
      >
        Run investigation
      </button>
    {/if}
  </div>

  {#if error}
    <div class="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
      {error}
    </div>
  {/if}

  {#if loading && runs.length === 0}
    <p class="text-sm text-slate-400">Loading investigation runs…</p>
  {:else if !activeRun}
    <p class="text-sm text-slate-400">
      No AI investigation runs yet. Link a finding and approve a public query to enrich this case.
    </p>
  {:else}
    <div class="space-y-4 rounded-lg border border-slate-800 bg-slate-950/70 p-4">
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3 text-xs">
        <div class="flex flex-wrap items-center gap-2">
          <span class="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 font-semibold uppercase text-slate-200">
            {activeRun.status}
          </span>
          <span class="text-slate-400">Stage: {activeRun.stage}</span>
          {#if activeRun.review_recommendation}
            <span class="rounded border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-sky-300">
              Router: {activeRun.review_recommendation}
            </span>
          {/if}
        </div>
        <span class="text-slate-500">{new Date(activeRun.created_at).toLocaleString()}</span>
      </div>

      <p class="text-xs text-slate-300">
        <span class="font-semibold text-slate-400">Approved public query:</span>
        {activeRun.approved_query}
      </p>

      {#if activeRun.failure_reason}
        <div class="rounded border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
          Degraded / failed ({activeRun.failure_reason}). Any retrieved sources remain visible below,
          and manual handoff publication stays available.
        </div>
      {/if}

      {#if activeRun.enrichment}
        <div class="flex flex-wrap items-center gap-3 rounded border border-slate-800 bg-slate-900/60 p-3 text-xs">
          {#if activeRun.enrichment.cve_id}
            <span class="font-mono font-semibold text-indigo-300">
              {activeRun.enrichment.cve_id}
            </span>
          {/if}
          <span
            class="rounded-full border px-2.5 py-0.5 font-medium {kevBadgeClasses(
              activeRun.enrichment.kev_status
            )}"
          >
            CISA KEV: {activeRun.enrichment.kev_status ?? 'unverified'}
          </span>
          {#if activeRun.enrichment.local_exploitation_note}
            <span class="text-slate-400">{activeRun.enrichment.local_exploitation_note}</span>
          {/if}
        </div>
      {/if}

      <div class="grid gap-4 lg:grid-cols-2">
        {#if activeRun.draft}
          <div class="space-y-2 rounded border border-slate-800 bg-slate-900/60 p-3.5 text-xs">
            <div class="flex items-center justify-between">
              <h3 class="font-semibold uppercase tracking-wide text-slate-300">SLM Draft</h3>
              <span class="rounded bg-slate-800 px-2 py-0.5 font-mono uppercase text-slate-200">
                {activeRun.draft.applicability}
              </span>
            </div>
            <p class="text-slate-300">
              <span class="font-semibold text-slate-400">Evidence IDs:</span>
              {activeRun.draft.evidence_ids.join(', ') || 'None'}
            </p>
            {#if activeRun.draft.missing.length > 0}
              <div>
                <span class="font-semibold text-amber-300">Missing local facts:</span>
                <ul class="mt-1 list-disc pl-5 text-amber-200">
                  {#each activeRun.draft.missing as m}
                    <li>{m}</li>
                  {/each}
                </ul>
              </div>
            {/if}
            {#if activeRun.draft.observations && activeRun.draft.observations.length > 0}
              <div>
                <span class="font-semibold text-slate-400">Observations:</span>
                <ul class="mt-1 list-disc pl-5 text-slate-200">
                  {#each activeRun.draft.observations as obs}
                    <li>{obs.text} [{obs.evidence_ids.join(', ')}]</li>
                  {/each}
                </ul>
              </div>
            {/if}
          </div>
        {/if}

        {#if activeRun.critique}
          <div class="space-y-2 rounded border border-sky-500/30 bg-slate-900/60 p-3.5 text-xs">
            <h3 class="font-semibold uppercase tracking-wide text-sky-300">Gemini 4 Neon Critique</h3>
            {#if activeRun.critique.gaps.length > 0}
              <div>
                <span class="font-semibold text-slate-400">Gaps:</span>
                <ul class="mt-1 list-disc pl-5 text-slate-200">
                  {#each activeRun.critique.gaps as g}
                    <li>{g}</li>
                  {/each}
                </ul>
              </div>
            {/if}
            {#if activeRun.critique.suggested_corrections.length > 0}
              <div>
                <span class="font-semibold text-slate-400">Suggested corrections:</span>
                <ul class="mt-1 list-disc pl-5 text-slate-200">
                  {#each activeRun.critique.suggested_corrections as sc}
                    <li>{sc}</li>
                  {/each}
                </ul>
              </div>
            {/if}
          </div>
        {/if}
      </div>

      {#if activeRun.sources.length > 0}
        <div class="space-y-2">
          <h3 class="text-xs font-semibold uppercase tracking-wide text-slate-400">
            Retrieved Public Advisories ({activeRun.sources.length})
          </h3>
          <ul class="space-y-2">
            {#each activeRun.sources as src (src.source_id)}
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
                  <span class="text-slate-500">{src.advisory_class}</span>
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
    <div class="w-full max-w-lg rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-xl">
      <h2 class="text-lg font-semibold text-white">Approve Public Advisory Query</h2>
      <p class="mt-1 text-xs text-slate-400">
        Only the exact public query preview below is sent to Tavily. Internal IPs, hostnames, emails,
        and credentials are redacted before any external model call.
      </p>

      <form onsubmit={handleApproveAndStart} class="mt-4 space-y-4">
        <div class="grid gap-3 sm:grid-cols-2">
          <div>
            <label for="inv-cve" class="block text-xs font-medium text-slate-300">
              Public CVE ID
            </label>
            <input
              id="inv-cve"
              type="text"
              bind:value={cveId}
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
          <span class="block text-xs font-medium text-slate-300">Findings to include</span>
          {#each caseDetail.findings as f (f.id)}
            <label class="flex items-center gap-2 text-xs text-slate-200">
              <input
                type="checkbox"
                checked={selectedFindingIds.includes(f.id)}
                onchange={(e) => toggleFinding(f.id, e.currentTarget.checked)}
              />
              <span>{f.source_label}: {f.summary.slice(0, 70)}</span>
            </label>
          {/each}
        </div>

        <label class="flex items-center gap-2 text-xs text-slate-300">
          <input type="checkbox" bind:checked={requestDeeperReview} />
          <span>Request deeper review (escalate to Gemini 4 Neon when enabled)</span>
        </label>

        <div class="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onclick={() => (showApprovalModal = false)}
            class="rounded-md border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={submitting || !queryPreview || selectedFindingIds.length === 0}
            class="rounded-md bg-indigo-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-indigo-500 disabled:opacity-40"
          >
            {submitting ? 'Submitting…' : 'Approve & run'}
          </button>
        </div>
      </form>
    </div>
  </div>
{/if}
