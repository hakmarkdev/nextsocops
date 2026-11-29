<script lang="ts">
  import { page } from '$app/state';
  import { getContext } from 'svelte';
  import {
    ApiClientError,
    createFinding,
    detachFinding,
    getCase,
    isAbortError,
    isSafeHttpsUrl,
    isValidUuid,
    linkFinding,
    listFindings,
    updateAssignee,
    updateCaseStatus,
    type CaseDetailResponse,
    type FindingView,
    type InvestigationRunView,
    type SessionInfo
  } from '$lib/api';
  import {
    buildHandoffDraftFromInvestigation,
    isValidCveId,
    MAX_TEXT_LENGTH,
    priorityClasses,
    type HandoffDraft
  } from '$lib/handoff-utils';
  import HandoffPanel from '$lib/HandoffPanel.svelte';
  import InvestigationPanel from '$lib/InvestigationPanel.svelte';

  const sessionCtx = getContext<{ current: SessionInfo | null; loading: boolean }>('session');

  function formatUtcDateTimeLocal(date: Date): string {
    return date.toISOString().slice(0, 16);
  }

  function parseUtcDateTimeLocal(value: string): string | null {
    const trimmed = value.trim();
    if (!trimmed) return null;
    const isoCandidate = trimmed.endsWith('Z') ? trimmed : `${trimmed}:00Z`;
    const parsed = new Date(isoCandidate);
    if (Number.isNaN(parsed.getTime())) return null;
    return parsed.toISOString();
  }

  let caseDetail = $state<CaseDetailResponse | null>(null);
  let allFindings = $state<FindingView[]>([]);
  let loading = $state(false);
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);

  let selectedAssignee = $state<string>('');
  let selectedExistingFinding = $state<string>('');

  // ClickHouse / team findings search filters
  let findingSearchQ = $state('');
  let findingSearchCve = $state('');
  let appliedSearchQ = $state('');
  let appliedSearchCve = $state('');
  let findingSearching = $state(false);
  let findingSearchError = $state<string | null>(null);

  // Create finding form
  let showNewFinding = $state(false);
  let fSourceLabel = $state('');
  let fObservedAt = $state(formatUtcDateTimeLocal(new Date()));
  let fSummary = $state('');
  let fSourceRef = $state('');
  let fCveId = $state('');
  let saving = $state(false);

  // Investigation -> Handoff editable draft import
  let pendingHandoffImport = $state<{ id: number; draft: HandoffDraft } | null>(null);
  let importCounter = 0;

  let caseId = $derived(page.params.id ?? '');
  let isAnalyst = $derived(sessionCtx.current?.role === 'analyst');
  let isOpen = $derived(caseDetail?.status === 'open');
  let hasActiveFindingSearch = $derived(appliedSearchQ !== '' || appliedSearchCve !== '');

  let activeMembers = $derived(caseDetail ? caseDetail.team_members.filter((m) => m.active) : []);
  let currentAssigneeIsInactive = $derived.by(() => {
    if (!caseDetail?.current_assignee_id) return false;
    return !activeMembers.some((m) => m.id === caseDetail?.current_assignee_id);
  });

  let unlinkedFindings = $derived.by(() => {
    if (!caseDetail) return [];
    const linkedIds = new Set(caseDetail.findings.map((f) => f.id));
    return allFindings.filter((f) => !linkedIds.has(f.id));
  });

  let caseRequestSeq = 0;
  let caseAbortController: AbortController | null = null;
  let findingSearchSeq = 0;
  let findingSearchAbortController: AbortController | null = null;

  async function refreshCase(preserveError = false) {
    const targetId = caseId;
    if (!targetId || !sessionCtx.current) {
      loading = false;
      return;
    }
    if (!isValidUuid(targetId)) {
      caseDetail = null;
      allFindings = [];
      loading = false;
      error = 'Invalid case ID format.';
      return;
    }

    caseAbortController?.abort();
    const controller = new AbortController();
    caseAbortController = controller;
    const seq = ++caseRequestSeq;

    loading = true;
    if (!preserveError) {
      error = null;
    }

    const searchParams =
      appliedSearchQ || appliedSearchCve
        ? {
            q: appliedSearchQ || undefined,
            cve_id: appliedSearchCve || undefined
          }
        : undefined;

    try {
      const [detail, teamFindings] = await Promise.all([
        getCase(targetId, { signal: controller.signal }),
        listFindings(searchParams, { signal: controller.signal })
      ]);
      if (seq !== caseRequestSeq) return;
      caseDetail = detail;
      allFindings = teamFindings;
      selectedAssignee = detail.current_assignee_id ?? '';
    } catch (err) {
      if (isAbortError(err) || seq !== caseRequestSeq) return;
      if (!preserveError) {
        error = err instanceof ApiClientError ? err.message : 'Failed to load case';
      }
    } finally {
      if (seq === caseRequestSeq) {
        loading = false;
      }
    }
  }

  async function runFindingSearch(qVal: string, cveVal: string) {
    if (!sessionCtx.current) return;

    findingSearchAbortController?.abort();
    const controller = new AbortController();
    findingSearchAbortController = controller;
    const seq = ++findingSearchSeq;

    findingSearching = true;
    findingSearchError = null;

    try {
      const results = await listFindings(
        {
          q: qVal || undefined,
          cve_id: cveVal || undefined
        },
        { signal: controller.signal }
      );
      if (seq !== findingSearchSeq) return;
      allFindings = results;
      appliedSearchQ = qVal;
      appliedSearchCve = cveVal;
      if (selectedExistingFinding && !results.some((f) => f.id === selectedExistingFinding)) {
        selectedExistingFinding = '';
      }
    } catch (err) {
      if (isAbortError(err) || seq !== findingSearchSeq) return;
      findingSearchError = err instanceof ApiClientError ? err.message : 'Failed to search findings';
    } finally {
      if (seq === findingSearchSeq) {
        findingSearching = false;
      }
    }
  }

  async function handleSearchFindings(e: SubmitEvent) {
    e.preventDefault();
    const trimmedQ = findingSearchQ.trim();
    const trimmedCve = findingSearchCve.trim();

    if (trimmedQ.length > 200) {
      findingSearchError = 'Keyword query must be at most 200 characters.';
      return;
    }
    if (trimmedCve && !isValidCveId(trimmedCve)) {
      findingSearchError = 'CVE filter must match CVE-YYYY-NNNN (e.g., CVE-2024-6387).';
      return;
    }

    await runFindingSearch(trimmedQ, trimmedCve);
  }

  async function handleClearFindingSearch() {
    findingSearchQ = '';
    findingSearchCve = '';
    findingSearchError = null;
    await runFindingSearch('', '');
  }

  $effect(() => {
    const _session = sessionCtx.current;
    const _id = caseId;

    caseAbortController?.abort();
    findingSearchAbortController?.abort();
    caseDetail = null;
    allFindings = [];
    selectedAssignee = '';
    selectedExistingFinding = '';
    findingSearchQ = '';
    findingSearchCve = '';
    appliedSearchQ = '';
    appliedSearchCve = '';
    findingSearching = false;
    findingSearchError = null;
    showNewFinding = false;
    pendingHandoffImport = null;
    notice = null;
    error = null;

    if (!_session) {
      loading = false;
      return;
    }

    if (!_id || !isValidUuid(_id)) {
      loading = false;
      error = 'Invalid case ID format.';
      return;
    }

    void refreshCase();

    return () => {
      caseAbortController?.abort();
      findingSearchAbortController?.abort();
    };
  });

  function toggleNewFindingForm() {
    showNewFinding = !showNewFinding;
    if (showNewFinding) {
      fObservedAt = formatUtcDateTimeLocal(new Date());
    }
  }

  function handleUseInvestigationDraft(run: InvestigationRunView) {
    if (!caseDetail || !run.draft) return;
    const prefilled = buildHandoffDraftFromInvestigation(run, caseDetail.findings);
    pendingHandoffImport = { id: ++importCounter, draft: prefilled };
  }

  async function handleAssigneeChange() {
    if (!caseDetail) return;
    saving = true;
    error = null;
    notice = null;
    try {
      const target = selectedAssignee === '' ? null : selectedAssignee;
      await updateAssignee(caseDetail.id, target, caseDetail.current_assignee_id);
      notice = 'Assignee updated.';
      await refreshCase();
    } catch (err) {
      error = err instanceof ApiClientError ? err.message : 'Failed to update assignee';
      await refreshCase(true);
    } finally {
      saving = false;
    }
  }

  async function handleToggleStatus() {
    if (!caseDetail) return;
    saving = true;
    error = null;
    notice = null;
    try {
      const next = caseDetail.status === 'open' ? 'closed' : 'open';
      await updateCaseStatus(caseDetail.id, next);
      notice = next === 'closed' ? 'Case closed.' : 'Case reopened.';
      await refreshCase();
    } catch (err) {
      error = err instanceof ApiClientError ? err.message : 'Failed to update status';
    } finally {
      saving = false;
    }
  }

  async function handleCreateAndLinkFinding(e: SubmitEvent) {
    e.preventDefault();
    if (!caseDetail) return;
    error = null;
    notice = null;

    const trimmedSourceLabel = fSourceLabel.trim();
    const trimmedSummary = fSummary.trim();
    const trimmedSourceRef = fSourceRef.trim();
    const trimmedCve = fCveId.trim();

    if (!trimmedSourceLabel || trimmedSourceLabel.length > 120) {
      error = 'Source label is required (max 120 characters).';
      return;
    }
    if (!trimmedSummary || trimmedSummary.length > MAX_TEXT_LENGTH) {
      error = `Summary is required (max ${MAX_TEXT_LENGTH} characters).`;
      return;
    }
    if (trimmedSourceRef.length > 500) {
      error = 'Source reference must be at most 500 characters.';
      return;
    }
    if (trimmedCve && !isValidCveId(trimmedCve)) {
      error = 'Public CVE ID must match CVE-YYYY-NNNN (e.g., CVE-2024-6387).';
      return;
    }
    const observedIso = parseUtcDateTimeLocal(fObservedAt);
    if (!observedIso) {
      error = 'Observed at (UTC) must be a valid timestamp.';
      return;
    }

    saving = true;
    try {
      const created = await createFinding({
        source_label: trimmedSourceLabel,
        observed_at: observedIso,
        summary: trimmedSummary,
        source_reference: trimmedSourceRef || null,
        cve_id: trimmedCve || null
      });
      await linkFinding(caseDetail.id, created.id);
      fSourceLabel = '';
      fObservedAt = formatUtcDateTimeLocal(new Date());
      fSummary = '';
      fSourceRef = '';
      fCveId = '';
      showNewFinding = false;
      notice = 'Finding created and linked.';
      await refreshCase();
    } catch (err) {
      error = err instanceof ApiClientError ? err.message : 'Failed to create finding';
    } finally {
      saving = false;
    }
  }

  async function handleLinkExisting() {
    if (!caseDetail || !selectedExistingFinding) return;
    saving = true;
    error = null;
    notice = null;
    try {
      await linkFinding(caseDetail.id, selectedExistingFinding);
      selectedExistingFinding = '';
      notice = 'Finding linked to case.';
      await refreshCase();
    } catch (err) {
      error = err instanceof ApiClientError ? err.message : 'Failed to link finding';
    } finally {
      saving = false;
    }
  }

  async function handleDetach(findingId: string) {
    if (!caseDetail) return;
    saving = true;
    error = null;
    notice = null;
    try {
      await detachFinding(caseDetail.id, findingId);
      notice = 'Finding detached.';
      await refreshCase();
    } catch (err) {
      error = err instanceof ApiClientError ? err.message : 'Failed to detach finding';
    } finally {
      saving = false;
    }
  }
</script>

{#if sessionCtx.loading}
  <p class="text-sm text-slate-400">Loading case…</p>
{:else if !sessionCtx.current}
  <p class="text-sm text-slate-400">
    Please
    <a href="/api/auth/login" data-sveltekit-reload class="text-emerald-400 underline">sign in</a>
    to view this case.
  </p>
{:else if loading && !caseDetail}
  <p class="text-sm text-slate-400">Loading case…</p>
{:else if !caseDetail}
  <div
    role="alert"
    class="rounded-md border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200"
  >
    {error ?? 'Case not found.'}
  </div>
{:else}
  <div class="space-y-6">
    <div class="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-4">
      <div class="space-y-2">
        <a href="/" class="text-xs text-slate-400 hover:text-slate-200">← Back to queue</a>
        <div class="flex flex-wrap items-center gap-2">
          <span
            class="rounded border px-2 py-0.5 text-xs font-medium uppercase {priorityClasses(
              caseDetail.priority
            )}"
          >
            {caseDetail.priority}
          </span>
          <span class="rounded border border-slate-700 bg-slate-800 px-2 py-0.5 text-xs uppercase text-slate-300">
            {caseDetail.status}
          </span>
          <h1 class="text-xl font-semibold text-white">{caseDetail.title}</h1>
        </div>
        <p class="text-xs text-slate-400">
          Case ID: <code class="text-slate-300">{caseDetail.id}</code> · Assignee:
          <span class="text-slate-200">
            {caseDetail.current_assignee_name ?? 'Unassigned'}{#if currentAssigneeIsInactive}
              {' '}(inactive){/if}
          </span>
          · Updated {new Date(caseDetail.updated_at).toLocaleString()}
        </p>
      </div>

      {#if isAnalyst}
        <div class="flex flex-wrap items-center gap-3">
          <div class="flex items-center gap-2">
            <label for="assignee-select" class="text-xs text-slate-400">Assignee</label>
            <select
              id="assignee-select"
              bind:value={selectedAssignee}
              disabled={!isOpen || saving}
              class="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 disabled:opacity-50"
            >
              <option value="">Unassigned</option>
              {#if currentAssigneeIsInactive && caseDetail.current_assignee_id}
                <option value={caseDetail.current_assignee_id} disabled>
                  {caseDetail.current_assignee_name ?? caseDetail.current_assignee_id} (inactive)
                </option>
              {/if}
              {#each activeMembers as member (member.id)}
                <option value={member.id}>{member.display_name} ({member.role})</option>
              {/each}
            </select>
            <button
              type="button"
              onclick={handleAssigneeChange}
              disabled={!isOpen || saving || selectedAssignee === (caseDetail.current_assignee_id ?? '')}
              class="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-40"
            >
              Save
            </button>
          </div>
          <button
            type="button"
            onclick={handleToggleStatus}
            disabled={saving}
            class="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            {isOpen ? 'Close case' : 'Reopen case'}
          </button>
        </div>
      {/if}
    </div>

    {#if error}
      <div
        role="alert"
        class="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
      >
        {error}
      </div>
    {/if}
    {#if notice}
      <div
        role="status"
        class="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200"
      >
        {notice}
      </div>
    {/if}

    <section class="space-y-4 rounded-xl border border-slate-800 bg-slate-900/50 p-5">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <h2 class="text-base font-semibold text-white">
          Linked Findings ({caseDetail.findings.length})
        </h2>
        {#if isAnalyst && isOpen}
          <div class="flex flex-wrap items-center gap-2">
            <form onsubmit={handleSearchFindings} class="flex flex-wrap items-center gap-1.5">
              <input
                type="search"
                aria-label="Search findings by keyword"
                maxlength="200"
                bind:value={findingSearchQ}
                placeholder="Search findings…"
                class="w-40 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 placeholder:text-slate-500"
              />
              <input
                type="text"
                aria-label="Filter findings by CVE ID"
                maxlength="32"
                bind:value={findingSearchCve}
                placeholder="CVE-YYYY-NNNN"
                class="w-32 rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-xs text-slate-200 placeholder:text-slate-500"
              />
              <button
                type="submit"
                disabled={findingSearching || saving}
                class="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-40"
              >
                {findingSearching ? 'Searching…' : 'Search'}
              </button>
              <button
                type="button"
                onclick={handleClearFindingSearch}
                disabled={findingSearching ||
                  saving ||
                  (!findingSearchQ && !findingSearchCve && !hasActiveFindingSearch && !findingSearchError)}
                class="rounded-md border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-slate-800 disabled:opacity-40"
              >
                Clear
              </button>
            </form>
            {#if unlinkedFindings.length > 0}
              <select
                aria-label="Link existing team finding"
                bind:value={selectedExistingFinding}
                class="max-w-xs rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">Link existing team finding…</option>
                {#each unlinkedFindings as uf (uf.id)}
                  <option value={uf.id}>
                    {uf.source_label}{uf.cve_id ? ` [${uf.cve_id}]` : ''}: {uf.summary.slice(0, 50)}
                  </option>
                {/each}
              </select>
              <button
                type="button"
                onclick={handleLinkExisting}
                disabled={!selectedExistingFinding || saving}
                class="rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-40"
              >
                Link
              </button>
            {:else if hasActiveFindingSearch && !findingSearching}
              <span class="text-xs text-slate-400">No matching unlinked findings.</span>
            {/if}
            <button
              type="button"
              onclick={toggleNewFindingForm}
              class="rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
            >
              {showNewFinding ? 'Cancel' : 'Add finding'}
            </button>
          </div>
        {/if}
      </div>

      {#if findingSearchError && isAnalyst && isOpen}
        <div
          role="alert"
          class="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
        >
          {findingSearchError}
        </div>
      {/if}

      {#if showNewFinding && isAnalyst && isOpen}
        <form
          onsubmit={handleCreateAndLinkFinding}
          class="space-y-3 rounded-lg border border-slate-800 bg-slate-950/70 p-4"
        >
          <div class="grid gap-3 sm:grid-cols-3">
            <div>
              <label for="f-source" class="block text-xs text-slate-300">Source label</label>
              <input
                id="f-source"
                type="text"
                required
                maxlength="120"
                bind:value={fSourceLabel}
                placeholder="e.g. EDR Alert"
                class="mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white"
              />
            </div>
            <div>
              <label for="f-observed-at" class="block text-xs text-slate-300">Observed at (UTC)</label>
              <input
                id="f-observed-at"
                type="datetime-local"
                required
                bind:value={fObservedAt}
                class="mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white"
              />
            </div>
            <div>
              <label for="f-cve" class="block text-xs text-slate-300">Public CVE ID (optional)</label>
              <input
                id="f-cve"
                type="text"
                pattern={'CVE-\\d{4}-\\d{4,}'}
                title="Format: CVE-YYYY-NNNN (e.g., CVE-2024-6387)"
                bind:value={fCveId}
                placeholder="CVE-2024-6387"
                class="mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white"
              />
            </div>
          </div>
          <div>
            <label for="f-summary" class="block text-xs text-slate-300">Summary (max 2,000 chars)</label>
            <textarea
              id="f-summary"
              required
              rows="3"
              maxlength="2000"
              bind:value={fSummary}
              class="mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-white"
            ></textarea>
          </div>
          <div>
            <label for="f-ref" class="block text-xs text-slate-300">Source reference (optional)</label>
            <input
              id="f-ref"
              type="text"
              maxlength="500"
              bind:value={fSourceRef}
              placeholder="Ticket ID or https:// reference"
              class="mt-1 w-full rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-sm text-white"
            />
          </div>
          <div class="flex justify-end">
            <button
              type="submit"
              disabled={saving}
              class="rounded-md bg-emerald-600 px-4 py-1.5 text-xs font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              Create &amp; link finding
            </button>
          </div>
        </form>
      {/if}

      {#if caseDetail.findings.length === 0}
        <p class="text-sm text-slate-400">No findings linked to this case yet.</p>
      {:else}
        <ul class="space-y-2.5">
          {#each caseDetail.findings as finding (finding.id)}
            <li class="rounded-lg border border-slate-800 bg-slate-950/60 p-3.5">
              <div class="flex flex-wrap items-start justify-between gap-2">
                <div class="space-y-1">
                  <div class="flex flex-wrap items-center gap-2 text-xs">
                    <span class="font-semibold text-slate-200">{finding.source_label}</span>
                    {#if finding.cve_id}
                      <span class="rounded bg-indigo-500/20 px-1.5 py-0.5 font-mono text-indigo-300">
                        {finding.cve_id}
                      </span>
                    {/if}
                    <span class="text-slate-500">
                      Observed {new Date(finding.observed_at).toLocaleString()}
                    </span>
                  </div>
                  <p class="whitespace-pre-wrap text-sm text-slate-200">{finding.summary}</p>
                  {#if finding.source_reference}
                    <p class="text-xs text-slate-400">
                      Ref:
                      {#if isSafeHttpsUrl(finding.source_reference)}
                        <a
                          href={finding.source_reference}
                          target="_blank"
                          rel="noopener noreferrer"
                          class="text-sky-400 underline"
                        >
                          {finding.source_reference}
                        </a>
                      {:else}
                        <span>{finding.source_reference}</span>
                      {/if}
                    </p>
                  {/if}
                </div>
                {#if isAnalyst && isOpen}
                  <button
                    type="button"
                    onclick={() => handleDetach(finding.id)}
                    disabled={saving}
                    class="rounded border border-slate-700 px-2 py-1 text-xs text-slate-400 hover:border-rose-500/40 hover:text-rose-300"
                  >
                    Detach
                  </button>
                {/if}
              </div>
            </li>
          {/each}
        </ul>
      {/if}
    </section>

    {#key caseDetail.id}
      <InvestigationPanel
        {caseDetail}
        session={sessionCtx.current}
        onUseDraftInHandoff={handleUseInvestigationDraft}
      />

      <HandoffPanel
        {caseDetail}
        session={sessionCtx.current}
        onMutated={refreshCase}
        importedDraft={pendingHandoffImport}
        onDraftImportConsumed={() => (pendingHandoffImport = null)}
      />
    {/key}

    <section class="space-y-3 rounded-xl border border-slate-800 bg-slate-900/50 p-5">
      <h2 class="text-base font-semibold text-white">Event Timeline ({caseDetail.events.length})</h2>
      <ul class="space-y-2 text-xs text-slate-300">
        {#each caseDetail.events as ev (ev.id)}
          <li class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/60 pb-2 last:border-0">
            <div>
              <span class="font-medium text-slate-100">{ev.event_type}</span>
              {#if ev.revision}
                <span class="ml-1 text-slate-400">(rev {ev.revision})</span>
              {/if}
              <span class="ml-1 text-slate-400">by {ev.actor_name}</span>
            </div>
            <span class="text-slate-500">{new Date(ev.created_at).toLocaleString()}</span>
          </li>
        {/each}
      </ul>
    </section>
  </div>
{/if}
