<script lang="ts">
  import { goto } from '$app/navigation';
  import { getContext, tick } from 'svelte';
  import {
    ApiClientError,
    createCase,
    isAbortError,
    listCases,
    type CaseListItem,
    type Priority,
    type SessionInfo
  } from '$lib/api';
  import {
    handoffStateClasses,
    handoffStateLabel,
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

  let showCreateModal = $state(false);
  let newTitle = $state('');
  let newPriority = $state<Priority>('medium');
  let creating = $state(false);
  let modalError = $state<string | null>(null);

  let newCaseTriggerEl = $state<HTMLButtonElement | null>(null);
  let titleInputEl = $state<HTMLInputElement | null>(null);

  let queueRequestSeq = 0;
  let queueAbortController: AbortController | null = null;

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

  function handleWindowKeydown(e: KeyboardEvent) {
    if (e.key === 'Escape' && showCreateModal && !creating) {
      e.preventDefault();
      closeCreateModal();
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
        <button
          type="button"
          bind:this={newCaseTriggerEl}
          onclick={openCreateModal}
          class="rounded-md bg-emerald-600 px-4 py-2 text-sm font-medium text-white hover:bg-emerald-500"
        >
          New case
        </button>
      {/if}
    </div>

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
{/if}
