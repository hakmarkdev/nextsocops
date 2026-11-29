<script lang="ts">
  import '../styles.css';
  import type { Snippet } from 'svelte';

  let { children }: { children: Snippet } = $props();
</script>

<div class="min-h-screen bg-slate-950 text-slate-100">
  <header class="border-b border-slate-800 bg-slate-900/80 backdrop-blur">
    <div class="mx-auto flex max-w-6xl items-center justify-between px-4 py-3">
      <a href="/" class="flex items-center gap-2 font-semibold tracking-tight text-slate-100">
        <span class="inline-block h-2.5 w-2.5 rounded-full bg-emerald-400"></span>
        <span>NextSOCOps</span>
      </a>
      <nav class="flex items-center gap-4 text-sm text-slate-300">
        <a href="/" class="hover:text-white">Cases</a>
      </nav>
    </div>
  </header>
  <main class="mx-auto max-w-6xl px-4 py-6">
    {@render children()}
  </main>
</div>
