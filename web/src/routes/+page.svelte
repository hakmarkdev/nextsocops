<script lang="ts">
  import { goto } from '$app/navigation';
  import { getContext, tick } from 'svelte';
  import {
    ApiClientError,
    createCase,
    getAnalyticsSummary,
    ingestFindingsBatch,
    isAbortError,
    listCases,
    type AnalyticsStorageMode,
    type AnalyticsSummaryResponse,
    type CaseListItem,
    type IngestFindingInput,
    type Priority,
    type SessionInfo
  } from '$lib/api';
  import {
    handoffStateClasses,
    handoffStateLabel,
    isValidCveId,
    MAX_TEXT_LENGTH,
    priorityClasses
  } from '$lib/handoff-utils';

  const sessionCtx = getContext<{ current: SessionInfo | null; loading: boolean }>('session');

  let assigneeFilter = $state<'me' | 'all' | 'unassigned'>('me');
  let statusFilter = $state<'open' | 'closed' | ''>('open');
  let cases = $state<CaseListItem[]>([]);
  let nextCursor = $state<string | null>(null);
  let loading = $state(false);
  let loadingMore = $state(false);
  let error = $state<string | null>(null);
  let notice = $state<string | null>(null);

  let analytics = $state<AnalyticsSummaryResponse | null>(null);
  let analyticsLoading = $state(false);
  let analyticsError = $state<string | null>(null);

  let showCreateModal = $state(false);
  let newTitle = $state('');
  let newPriority = $state<Priority>('medium');
  let creating = $state(false);
  let modalError = $state<string | null>(null);

  let showIngestModal = $state(false);
  let ingestJson = $state('');
  let ingesting = $state(false);
  let ingestModalError = $state<string | null>(null);

  let newCaseTriggerEl = $state<HTMLButtonElement | null>(null);
  let titleInputEl = $state<HTMLInputElement | null>(null);
  let ingestTriggerEl = $state<HTMLButtonElement | null>(null);
  let ingestTextareaEl = $state<HTMLTextAreaElement | null>(null);

  let queueRequestSeq = 0;
  let queueAbortController: AbortController | null = null;
  let analyticsRequestSeq = 0;
  let analyticsAbortController: AbortController | null = null;

  function storageModeLabel(mode: AnalyticsStorageMode): string {
    switch (mode) {
      case 'hybrid_clickhouse':
        return 'Hybrid ClickHouse';
      case 'postgres_only':
        return 'PostgreSQL';
      case 'postgres_fallback':
        return 'Postgres Fallback';
    }
  }

  function storageModeClasses(mode: AnalyticsStorageMode): string {
    switch (mode) {
      case 'hybrid_clickhouse':
        return 'border-emerald-500/40 bg-emerald-500/15 text-emerald-300';
      case 'postgres_only':
        return 'border-sky-500/40 bg-sky-500/15 text-sky-300';
      case 'postgres_fallback':
        return 'border-amber-500/40 bg-amber-500/15 text-amber-300';
    }
  }

  function formatAckSeconds(seconds: number | null): string {
    if (seconds === null || !Number.isFinite(seconds)) return '—';
    if (seconds < 60) return `${Math.round(seconds)}s`;
    if (seconds < 3600) return `${(seconds / 60).toFixed(1)}m`;
    return `${(seconds / 3600).toFixed(1)}h`;
  }

  function formatDurationMs(ms: number | null): string {
    if (ms === null || !Number.isFinite(ms)) return '—';
    if (ms < 1000) return `${Math.round(ms)}ms`;
    return `${(ms / 1000).toFixed(1)}s`;
  }

  function buildSampleIngestJson(): string {
    const now = new Date();
    const older = new Date(now.getTime() - 15 * 60 * 1000);
    const sample: IngestFindingInput[] = [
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

  async function loadAnalytics() {
    if (!sessionCtx.current) return;

    analyticsAbortController?.abort();
    const controller = new AbortController();
    analyticsAbortController = controller;
    const seq = ++analyticsRequestSeq;

    analyticsLoading = true;
    analyticsError = null;

    try {
      const res = await getAnalyticsSummary({ signal: controller.signal });
      if (seq !== analyticsRequestSeq) return;
      analytics = res;
    } catch (err) {
      if (isAbortError(err) || seq !== analyticsRequestSeq) return;
      analyticsError = err instanceof ApiClientError ? err.message : 'Failed to load SOC metrics';
    } finally {
      if (seq === analyticsRequestSeq) {
        analyticsLoading = false;
      }
    }
  }

  async function loadQueue(append = false) {
    if (!sessionCtx.current) return;
    if (append && (loadingMore || loading || !nextCursor)) return;

    if (!append) {
      queueAbortController?.abort();
    }
    const controller = new AbortController();
    queueAbortController = controller;
    const seq = ++queueRequestSeq;

    if (append) {
      loadingMore = true;
    } else {
      loading = true;
    }
    error = null;

    try {
      const res = await listCases(
        {
          assignee: assigneeFilter,
          status: statusFilter || undefined,
          cursor: append ? (nextCursor ?? undefined) : undefined
        },
        { signal: controller.signal }
      );
      if (seq !== queueRequestSeq) return;
      if (append) {
        const seen = new Set(cases.map((c) => c.id));
        const merged = [...cases];
        for (const item of res.items) {
          if (!seen.has(item.id)) {
            seen.add(item.id);
            merged.push(item);
          }
        }
        cases = merged;
      } else {
        cases = res.items;
      }
      nextCursor = res.next_cursor;
    } catch (err) {
      if (isAbortError(err) || seq !== queueRequestSeq) return;
      error = err instanceof ApiClientError ? err.message : 'Failed to load cases';
    } finally {
      if (seq === queueRequestSeq) {
        loading = false;
        loadingMore = false;
      }
    }
  }

  $effect(() => {
    const _session = sessionCtx.current;
    if (!_session) {
      analyticsAbortController?.abort();
      analytics = null;
      analyticsError = null;
      analyticsLoading = false;
      return;
    }
    void loadAnalytics();
    return () => {
      analyticsAbortController?.abort();
    };
  });

  $effect(() => {
    const _session = sessionCtx.current;
    const _assignee = assigneeFilter;
    const _status = statusFilter;
    if (!_session) {
      queueAbortController?.abort();
      cases = [];
      nextCursor = null;
      loading = false;
      loadingMore = false;
      return;
    }
    void loadQueue(false);
    return () => {
      queueAbortController?.abort();
    };
  });

  async function openCreateModal() {
    modalError = null;
    showCreateModal = true;
    await tick();
    titleInputEl?.focus();
  }

  function closeCreateModal() {
    showCreateModal = false;
    modalError = null;
    newCaseTriggerEl?.focus();
  }

  async function openIngestModal() {
    ingestModalError = null;
    if (!ingestJson.trim()) {
      ingestJson = buildSampleIngestJson();
    }
    showIngestModal = true;
    await tick();
    ingestTextareaEl?.focus();
  }

  function closeIngestModal() {
    showIngestModal = false;
    ingestModalError = null;
    ingestTriggerEl?.focus();
  }

  function loadSampleIntoIngest() {
    ingestModalError = null;
    ingestJson = buildSampleIngestJson();
  }

  function validateIngestBatch(rawText: string): { items?: IngestFindingInput[]; error?: string } {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawText);
    } catch {
      return { error: 'Input must be valid JSON.' };
    }

    if (!Array.isArray(parsed)) {
      return { error: 'Payload must be a JSON array of SIEM findings.' };
    }
    if (parsed.length === 0 || parsed.length > 1000) {
      return { error: 'Provide between 1 and 1,000 findings per batch.' };
    }

    const validated: IngestFindingInput[] = [];
    for (let i = 0; i < parsed.length; i++) {
      const row = parsed[i];
      if (!row || typeof row !== 'object' || Array.isArray(row)) {
        return { error: `Item #${i + 1} must be a JSON object.` };
      }
      const record = row as Record<string, unknown>;
      const sourceLabel = typeof record.source_label === 'string' ? record.source_label.trim() : '';
      if (!sourceLabel || sourceLabel.length > 120) {
        return { error: `Item #${i + 1}: source_label is required (1..=120 chars).` };
      }

      const observedAtRaw = typeof record.observed_at === 'string' ? record.observed_at.trim() : '';
      const observedDate = observedAtRaw ? new Date(observedAtRaw) : null;
      if (!observedAtRaw || !observedDate || Number.isNaN(observedDate.getTime())) {
        return { error: `Item #${i + 1}: observed_at must be a valid ISO-8601 timestamp.` };
      }

      const summary = typeof record.summary === 'string' ? record.summary.trim() : '';
      if (!summary || summary.length > MAX_TEXT_LENGTH) {
        return { error: `Item #${i + 1}: summary is required (1..=${MAX_TEXT_LENGTH} chars).` };
      }

      let sourceRef: string | null = null;
      if (record.source_reference !== undefined && record.source_reference !== null) {
        if (typeof record.source_reference !== 'string') {
          return { error: `Item #${i + 1}: source_reference must be a string or null.` };
        }
        const trimmedRef = record.source_reference.trim();
        if (trimmedRef.length > 500) {
          return { error: `Item #${i + 1}: source_reference must be at most 500 chars.` };
        }
        sourceRef = trimmedRef || null;
      }

      let cveId: string | null = null;
      if (record.cve_id !== undefined && record.cve_id !== null) {
        if (typeof record.cve_id !== 'string') {
          return { error: `Item #${i + 1}: cve_id must be a string or null.` };
        }
        const trimmedCve = record.cve_id.trim();
        if (trimmedCve) {
          if (!isValidCveId(trimmedCve)) {
            return { error: `Item #${i + 1}: cve_id must match CVE-YYYY-NNNN.` };
          }
          cveId = trimmedCve;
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

    return { items: validated };
  }

  async function handleBulkIngest(e: SubmitEvent) {
    e.preventDefault();
    const check = validateIngestBatch(ingestJson);
    if (check.error || !check.items) {
      ingestModalError = check.error ?? 'Invalid payload.';
      return;
    }

    ingesting = true;
    ingestModalError = null;
    notice = null;
    try {
      const res = await ingestFindingsBatch(check.items);
      showIngestModal = false;
      ingestJson = '';
      notice = `Ingested ${res.ingested} finding${res.ingested === 1 ? '' : 's'} into ${res.storage}.`;
      ingestTriggerEl?.focus();
      void loadAnalytics();
    } catch (err) {
      ingestModalError = err instanceof ApiClientError ? err.message : 'Failed to ingest findings';
    } finally {
      ingesting = false;
    }
  }

  function handleWindowKeydown(e: KeyboardEvent) {
    if (e.key !== 'Escape') return;
    if (showCreateModal && !creating) {
      e.preventDefault();
      closeCreateModal();
    } else if (showIngestModal && !ingesting) {
      e.preventDefault();
      closeIngestModal();
    }
  }

  async function handleCreateCase(e: SubmitEvent) {
    e.preventDefault();
    const trimmedTitle = newTitle.trim();
    if (!trimmedTitle) {
      modalError = 'Title is required.';
      return;
    }
    creating = true;
    modalError = null;
    try {
      const created = await createCase({ title: trimmedTitle, priority: newPriority });
      newTitle = '';
      newPriority = 'medium';
      showCreateModal = false;
      await goto(`/cases/${encodeURIComponent(created.id)}`);
    } catch (err) {
      modalError = err instanceof ApiClientError ? err.message : 'Failed to create case';
    } finally {
      creating = false;
    }
  }
</script>

<svelte:window onkeydown={handleWindowKeydown} />

{#if sessionCtx.loading}
  <p class="text-sm text-slate-400">Loading workspace…</p>
{:else if !sessionCtx.current}
  <section class="mx-auto max-w-lg rounded-xl border border-slate-800 bg-slate-900/70 p-8 text-center">
    <h1 class="text-2xl font-semibold text-white">NextSOCOps Console</h1>
    <p class="mt-2 text-sm text-slate-400">
      Sign in with your provisioned SOC analyst or reader account to view cases, publish cited shift
      handoffs, and acknowledge transfers.
    </p>
    <a
      href="/api/auth/login"
      data-sveltekit-reload
      class="mt-6 inline-block rounded-md bg-emerald-600 px-5 py-2.5 text-sm font-medium text-white hover:bg-emerald-500"
    >
      Sign in with OIDC
    </a>
  </section>
{:else}
  <section class="space-y-5">
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-2xl font-semibold tracking-tight text-white">Case Queue</h1>
        <p class="text-sm text-slate-400">Track active investigations and shift-handoff receipts.</p>
      </div>
      {#if sessionCtx.current.role === 'analyst'}
        <div class="flex flex-wrap items-center gap-2">
          <button
            type="button"
            bind:this={ingestTriggerEl}
            onclick={openIngestModal}
            class="rounded-md border border-slate-700 bg-slate-900 px-3.5 py-2 text-sm font-medium text-slate-200 hover:bg-slate-800"
          >
            Bulk ingest findings
          </button>
          <button
            type="button"
            bind:this={newCaseTriggerEl}
            onclick={openCreateModal}
            class="rounded-md bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500"
          >
            New case
          </button>
        </div>
      {/if}
    </div>

    {#if notice}
      <div
        role="status"
        class="rounded-md border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-sm text-emerald-200"
      >
        {notice}
      </div>
    {/if}

    <section
      aria-label="SOC Telemetry and Handoff KPI"
      class="rounded-xl border border-slate-800 bg-slate-900/60 p-4"
    >
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex items-center gap-2">
          <h2 class="text-xs font-semibold uppercase tracking-wider text-slate-300">
            SOC Telemetry &amp; Handoff KPI
          </h2>
          {#if analytics}
            <span
              class="rounded-full border px-2 py-0.5 text-[11px] font-medium {storageModeClasses(
                analytics.storage_mode
              )}"
            >
              {storageModeLabel(analytics.storage_mode)}
            </span>
          {/if}
        </div>
        {#if analyticsError}
          <div class="flex items-center gap-2 text-xs text-amber-300" role="status">
            <span>Telemetry unavailable: {analyticsError}</span>
            <button
              type="button"
              onclick={() => void loadAnalytics()}
              class="rounded border border-slate-700 px-2 py-0.5 text-[11px] text-slate-200 hover:bg-slate-800"
            >
              Retry
            </button>
          </div>
        {:else if analyticsLoading && !analytics}
          <span class="text-xs text-slate-400">Loading telemetry…</span>
        {/if}
      </div>

      {#if analytics}
        <div class="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div class="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3">
            <p class="text-[11px] uppercase tracking-wide text-slate-400">Findings Lake</p>
            <p class="mt-1 text-lg font-semibold text-white">{analytics.findings_total}</p>
            <p class="text-xs text-slate-400">{analytics.findings_last_24h} in last 24h</p>
          </div>

          <div class="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3">
            <p class="text-[11px] uppercase tracking-wide text-slate-400">Handoffs Acknowledged</p>
            <p class="mt-1 text-lg font-semibold text-white">{analytics.handoffs_acknowledged}</p>
            <p class="text-xs text-slate-400">
              p50 {formatAckSeconds(analytics.p50_handoff_ack_seconds)} · p95
              {formatAckSeconds(analytics.p95_handoff_ack_seconds)}
            </p>
          </div>

          <div class="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3">
            <p class="text-[11px] uppercase tracking-wide text-slate-400">KEV Investigations</p>
            <p class="mt-1 text-lg font-semibold text-white">
              {analytics.investigations_kev_listed}
              <span class="text-xs font-normal text-slate-400">
                / {analytics.investigations_total} total
              </span>
            </p>
            <p class="text-xs text-slate-400">
              p50 run {formatDurationMs(analytics.p50_investigation_ms)}
            </p>
          </div>

          <div class="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3">
            <p class="text-[11px] uppercase tracking-wide text-slate-400">Top CVEs</p>
            {#if analytics.top_cves.length === 0}
              <p class="mt-1 text-xs text-slate-500">None recorded</p>
            {:else}
              <div class="mt-1.5 flex flex-wrap gap-1.5">
                {#each analytics.top_cves.slice(0, 5) as item (item.cve_id)}
                  <span
                    class="rounded border border-indigo-500/30 bg-indigo-500/15 px-1.5 py-0.5 font-mono text-[11px] text-indigo-200"
                  >
                    {item.cve_id} ({item.count})
                  </span>
                {/each}
              </div>
            {/if}
          </div>
        </div>
      {/if}
    </section>

    <div class="flex flex-wrap items-center gap-3 rounded-lg border border-slate-800 bg-slate-900/60 p-3">
      <div
        role="group"
        aria-label="Case assignee filter"
        class="flex items-center gap-1 rounded-md bg-slate-950 p-1 text-xs"
      >
        <button
          type="button"
          aria-pressed={assigneeFilter === 'me'}
          onclick={() => (assigneeFilter = 'me')}
          class="rounded px-3 py-1.5 font-medium transition {assigneeFilter === 'me'
            ? 'bg-slate-800 text-white'
            : 'text-slate-400 hover:text-slate-200'}"
        >
          My cases
        </button>
        <button
          type="button"
          aria-pressed={assigneeFilter === 'all'}
          onclick={() => (assigneeFilter = 'all')}
          class="rounded px-3 py-1.5 font-medium transition {assigneeFilter === 'all'
            ? 'bg-slate-800 text-white'
            : 'text-slate-400 hover:text-slate-200'}"
        >
          All team
        </button>
        <button
          type="button"
          aria-pressed={assigneeFilter === 'unassigned'}
          onclick={() => (assigneeFilter = 'unassigned')}
          class="rounded px-3 py-1.5 font-medium transition {assigneeFilter === 'unassigned'
            ? 'bg-slate-800 text-white'
            : 'text-slate-400 hover:text-slate-200'}"
        >
          Unassigned
        </button>
      </div>

      <div class="flex items-center gap-2 text-xs text-slate-300">
        <label for="status-filter">Status:</label>
        <select
          id="status-filter"
          bind:value={statusFilter}
          class="rounded-md border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200"
        >
          <option value="open">Open</option>
          <option value="closed">Closed</option>
          <option value="">All</option>
        </select>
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

    <div class="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
      {#if loading && cases.length === 0}
        <p class="p-6 text-sm text-slate-400">Loading cases…</p>
      {:else if cases.length === 0}
        <p class="p-6 text-sm text-slate-400">No cases match the selected filters.</p>
      {:else}
        <ul class="divide-y divide-slate-800">
          {#each cases as item (item.id)}
            <li>
              <a
                href={`/cases/${encodeURIComponent(item.id)}`}
                class="flex flex-wrap items-center justify-between gap-4 px-5 py-4 transition hover:bg-slate-800/40"
              >
                <div class="min-w-0 flex-1 space-y-1">
                  <div class="flex flex-wrap items-center gap-2">
                    <span
                      class="rounded border px-2 py-0.5 text-xs font-medium uppercase {priorityClasses(
                        item.priority
                      )}"
                    >
                      {item.priority}
                    </span>
                    <span class="truncate font-medium text-slate-100">{item.title}</span>
                  </div>
                  <div class="flex flex-wrap items-center gap-3 text-xs text-slate-400">
                    <span>Assignee: {item.current_assignee_name ?? 'Unassigned'}</span>
                    <span>Status: {item.status}</span>
                    {#if item.latest_revision}
                      <span>Handoff rev {item.latest_revision}</span>
                    {/if}
                    <span>Updated {new Date(item.updated_at).toLocaleString()}</span>
                  </div>
                </div>
                <div class="flex items-center gap-2">
                  {#if item.handoff_state}
                    <span
                      class="rounded-full border px-2.5 py-0.5 text-xs font-medium {handoffStateClasses(
                        item.handoff_state
                      )}"
                    >
                      {handoffStateLabel(item.handoff_state)}
                    </span>
                  {/if}
                </div>
              </a>
            </li>
          {/each}
        </ul>
      {/if}
    </div>

    {#if nextCursor}
      <div class="flex justify-center">
        <button
          type="button"
          disabled={loading || loadingMore}
          onclick={() => loadQueue(true)}
          class="rounded-md border border-slate-700 bg-slate-900 px-4 py-2 text-sm text-slate-200 hover:bg-slate-800 disabled:opacity-50"
        >
          {loadingMore ? 'Loading…' : 'Load more'}
        </button>
      </div>
    {/if}
  </section>

  {#if showCreateModal}
    <div class="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="create-case-title"
        class="w-full max-w-md rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-xl"
      >
        <h2 id="create-case-title" class="text-lg font-semibold text-white">Create SOC Case</h2>

        {#if modalError}
          <div
            role="alert"
            class="mt-3 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
          >
            {modalError}
          </div>
        {/if}

        <form onsubmit={handleCreateCase} class="mt-4 space-y-4">
          <div>
            <label for="case-title" class="block text-xs font-medium text-slate-300">Title</label>
            <input
              id="case-title"
              bind:this={titleInputEl}
              type="text"
              required
              maxlength="200"
              bind:value={newTitle}
              placeholder="e.g. Bastion OpenSSH exposure triage"
              class="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label for="case-priority" class="block text-xs font-medium text-slate-300">Priority</label>
            <select
              id="case-priority"
              bind:value={newPriority}
              class="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
            >
              <option value="low">Low</option>
              <option value="medium">Medium</option>
              <option value="high">High</option>
              <option value="critical">Critical</option>
            </select>
          </div>
          <div class="flex justify-end gap-2 pt-2">
            <button
              type="button"
              disabled={creating}
              onclick={closeCreateModal}
              class="rounded-md border border-slate-700 px-3 py-1.5 text-sm text-slate-300 hover:bg-slate-800 disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creating}
              class="rounded-md bg-emerald-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {creating ? 'Creating…' : 'Create'}
            </button>
          </div>
        </form>
      </div>
    </div>
  {/if}

  {#if showIngestModal}
    <div class="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="bulk-ingest-title"
        class="w-full max-w-2xl rounded-xl border border-slate-700 bg-slate-900 p-6 shadow-xl"
      >
        <div class="flex flex-wrap items-center justify-between gap-2">
          <h2 id="bulk-ingest-title" class="text-lg font-semibold text-white">
            Bulk Ingest SIEM Findings
          </h2>
          <button
            type="button"
            disabled={ingesting}
            onclick={loadSampleIntoIngest}
            class="rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
          >
            Load 2-item sample
          </button>
        </div>
        <p class="mt-1 text-xs text-slate-400">
          Paste a JSON array of 1–1,000 findings (<code class="text-slate-300">source_label</code>,
          <code class="text-slate-300">observed_at</code>, <code class="text-slate-300">summary</code>,
          optional <code class="text-slate-300">source_reference</code> and
          <code class="text-slate-300">cve_id</code>).
        </p>

        {#if ingestModalError}
          <div
            role="alert"
            class="mt-3 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200"
          >
            {ingestModalError}
          </div>
        {/if}

        <form onsubmit={handleBulkIngest} class="mt-4 space-y-4">
          <div>
            <label for="bulk-ingest-json" class="block text-xs font-medium text-slate-300">
              Findings JSON array
            </label>
            <textarea
              id="bulk-ingest-json"
              bind:this={ingestTextareaEl}
              rows="12"
              required
              bind:value={ingestJson}
              spellcheck="false"
              class="mt-1 w-full rounded-md border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100"
            ></textarea>
          </div>
          <div class="flex justify-end gap-2 pt-1">
            <button
              type="button"
              disabled={ingesting}
              onclick={closeIngestModal}
              class="rounded-md border border-slate-700 px-3 py-1.5 text-sm text-slate-300 hover:bg-slate-800 disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={ingesting}
              class="rounded-md bg-emerald-600 px-4 py-1.5 text-sm font-medium text-white hover:bg-emerald-500 disabled:opacity-50"
            >
              {ingesting ? 'Ingesting…' : 'Ingest batch'}
            </button>
          </div>
        </form>
      </div>
    </div>
  {/if}
{/if}
