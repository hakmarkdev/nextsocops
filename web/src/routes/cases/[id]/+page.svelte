<script lang="ts">
  import { page } from '$app/state';
  import { getContext } from 'svelte';
  import {
    ApiClientError,
    createFinding,
    detachFinding,
    getCase,
    isSafeHttpsUrl,
    linkFinding,
    listFindings,
    updateAssignee,
    updateCaseStatus,
    type CaseDetailResponse,
    type FindingView,
    type SessionInfo
  } from '$lib/api';
  import { priorityClasses } from '$lib/handoff-utils';
  import HandoffPanel from '$lib/HandoffPanel.svelte';
  import InvestigationPanel from '$lib/InvestigationPanel.svelte';

  const sessionCtx = getContext<{ current: SessionInfo | null; loading: boolean }>('session');

  let caseDetail = $state<CaseDetailResponse | null>(null);
  let allFindings = $state<FindingView[]>([]);
  let loading = $state(true);
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);

  let selectedAssignee = $state<string>('');
  let selectedExistingFinding = $state<string>('');

  // Create finding form
  let showNewFinding = $state(false);
  let fSourceLabel = $state('');
  let fSummary = $state('');
  let fSourceRef = $state('');
  let fCveId = $state('');
  let saving = $state(false);

  let caseId = $derived(page.params.id ?? '');
  let isAnalyst = $derived(sessionCtx.current?.role === 'analyst');
  let isOpen = $derived(caseDetail?.status === 'open');

  let unlinkedFindings = $derived.by(() => {
    if (!caseDetail) return [];
    const linkedIds = new Set(caseDetail.findings.map((f) => f.id));
    return allFindings.filter((f) => !linkedIds.has(f.id));
  });

  async function refreshCase() {
    if (!caseId || !sessionCtx.current) return;
    loading = true;
    error = null;
    try {
      const [detail, teamFindings] = await Promise.all([getCase(caseId), listFindings()]);
      caseDetail = detail;
      allFindings = teamFindings;
      selectedAssignee = detail.current_assignee_id ?? '';
    } catch (err) {
      error = err instanceof ApiClientError ? err.message : 'Failed to load case';
    } finally {
      loading = false;
    }
  }

  $effect(() => {
    const _session = sessionCtx.current;
    const _id = caseId;
    if (_session && _id) {
      void refreshCase();
    }
  });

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
      await refreshCase();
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
    saving = true;
    error = null;
    notice = null;
    try {
      const created = await createFinding({
        source_label: fSourceLabel.trim(),
        observed_at: new Date().toISOString(),
        summary: fSummary.trim(),
        source_reference: fSourceRef.trim() || null,
        cve_id: fCveId.trim() || null
      });
      await linkFinding(caseDetail.id, created.id);
      fSourceLabel = '';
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

{#if sessionCtx.loading || (loading && !caseDetail)}
  <p class="text-sm text-slate-400">Loading case…</p>
{:else if !sessionCtx.current}
  <p class="text-sm text-slate-400">
    Please <a href="/api/auth/login" class="text-emerald-400 underline">sign in</a> to view this case.
  </p>
{:else if !caseDetail}
  <div class="rounded-md border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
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
          Case ID: <code class="text-slate-300">{caseDetail.id}</code> · Updated
          {new Date(caseDetail.updated_at).toLocaleString()}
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
              {#each caseDetail.team_members.filter((m) => m.active) as member (member.id)}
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
      <div class="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
        {error}
      </div>
    {/if}
    {#if notice}
      <div class="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 text-sm text-emerald-200">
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
            {#if unlinkedFindings.length > 0}
              <select
                bind:value={selectedExistingFinding}
                class="max-w-xs rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
              >
                <option value="">Link existing team finding…</option>
                {#each unlinkedFindings as uf (uf.id)}
                  <option value={uf.id}>{uf.source_label}: {uf.summary.slice(0, 50)}</option>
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
            {/if}
            <button
              type="button"
              onclick={() => (showNewFinding = !showNewFinding)}
              class="rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
            >
              {showNewFinding ? 'Cancel' : 'Add finding'}
            </button>
          </div>
        {/if}
      </div>

      {#if showNewFinding && isAnalyst && isOpen}
        <form
          onsubmit={handleCreateAndLinkFinding}
          class="space-y-3 rounded-lg border border-slate-800 bg-slate-950/70 p-4"
        >
          <div class="grid gap-3 sm:grid-cols-2">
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
              <label for="f-cve" class="block text-xs text-slate-300">Public CVE ID (optional)</label>
              <input
                id="f-cve"
                type="text"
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

    <InvestigationPanel {caseDetail} session={sessionCtx.current} />

    <HandoffPanel
      {caseDetail}
      session={sessionCtx.current}
      onMutated={refreshCase}
    />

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
