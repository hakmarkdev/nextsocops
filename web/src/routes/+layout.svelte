<script lang="ts">
  import '../styles.css';
  import { goto } from '$app/navigation';
  import { onMount, setContext, type Snippet } from 'svelte';
  import { fetchSession, logout, setUnauthorizedHandler, type SessionInfo } from '#lib/api.ts';

  let { children }: { children: Snippet } = $props();

  let session = $state<SessionInfo | null>(null);
  let loadingSession = $state(true);
  let sessionError = $state<string | null>(null);

  setContext('session', {
    get current() {
      return session;
    },
    get loading() {
      return loadingSession;
    }
  });

  onMount(() => {
    setUnauthorizedHandler(() => {
      session = null;
    });

    const controller = new AbortController();
    void (async () => {
      try {
        session = await fetchSession({ signal: controller.signal });
      } catch (err) {
        if (controller.signal.aborted) return;
        sessionError = err instanceof Error ? err.message : 'Failed to load session';
      } finally {
        if (!controller.signal.aborted) {
          loadingSession = false;
        }
      }
    })();

    return () => {
      controller.abort();
      setUnauthorizedHandler(null);
    };
  });

  async function handleLogout() {
    sessionError = null;
    try {
      await logout();
      session = null;
      await goto('/');
    } catch (err) {
      sessionError = err instanceof Error ? err.message : 'Logout failed';
    }
  }
</script>

<div class="min-h-screen bg-slate-950 text-slate-100">
  <header class="border-b border-slate-800 bg-slate-900/80 backdrop-blur">
    <div class="mx-auto flex max-w-6xl items-center justify-between px-4 py-3">
      <div class="flex items-center gap-6">
        <a href="/" class="flex items-center gap-2 font-semibold tracking-tight text-slate-100">
          <span class="inline-block h-2.5 w-2.5 rounded-full bg-emerald-400"></span>
          <span>NextSOCOps</span>
        </a>
        <nav aria-label="Primary" class="flex items-center gap-4 text-sm text-slate-300">
          <a href="/" class="hover:text-white">Case Queue</a>
        </nav>
      </div>
      <div class="flex items-center gap-3 text-sm">
        {#if loadingSession}
          <span class="text-slate-400">Checking session…</span>
        {:else if session}
          <span class="text-slate-300">
            {session.display_name}
            <span class="ml-1 rounded border border-slate-700 bg-slate-800 px-1.5 py-0.5 text-xs uppercase text-slate-300">
              {session.role}
            </span>
          </span>
          <button
            type="button"
            onclick={handleLogout}
            class="rounded-md border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
          >
            Sign out
          </button>
        {:else}
          <a
            href="/api/auth/login"
            data-sveltekit-reload
            class="rounded-md bg-emerald-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-emerald-500"
          >
            Sign in with OIDC
          </a>
        {/if}
      </div>
    </div>
  </header>

  <main class="mx-auto max-w-6xl px-4 py-6">
    {#if sessionError}
      <div
        role="alert"
        class="mb-4 rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-sm text-rose-200"
      >
        {sessionError}
      </div>
    {/if}
    {@render children()}
  </main>
</div>
