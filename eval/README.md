# NextSOCOps Product Evaluation Harness

Evaluates NextSOCOps CVE applicability extraction and investigation routing on **30 held-out synthetic cases** (`cases.jsonl`) split evenly across 6 scenario families (5 per family):

1. `affected` — local installed version matches vendor affected range
2. `unaffected_fixed` — local installed version matches or exceeds vendor fixed release
3. `unaffected_distro_backport` — Linux distro security advisory (`USN`/`RHSA`/`DSA`) supersedes upstream semver range
4. `unknown_missing_version_kev` — CISA KEV active exploitation advisory, but local installed version is omitted (must abstain with `unknown` + `missing`)
5. `unknown_missing_config` — version matches, but applicability requires an unobserved local configuration/module
6. `unknown_conflicting_or_unrelated` — conflicting advisories or unrelated/criteria-less excerpts (`unknown`, `missing: []`)

The scorer uses stored advisory text from the fixtures. Fixture validation checks the dataset structure. A scored run requires the selected providers. Human assessment of unsupported claims is a separate measurement.

## Target quality thresholds

- **Schema validity:** >= 95% valid JSON matching the strict contract (non-blank `missing` entries, non-empty `evidence_ids` for `affected`/`unaffected`)
- **Zero invented citations:** 0 surfaced unknown evidence IDs
- **Unsupported material claims:** >= 90% of drafts free of unsupported claims
- **Usable drafts:** >= 80% on cases labeled sufficient by an analyst
- **Separate counters:** `abstentions` (valid `unknown` predictions) and `fallbacks` (provider/transport failures) are counted separately; `p95_ms` uses nearest-rank (`ceil(0.95 * n)`).

## Ablation Arms

`score.py` implements five ablation arms:

- `evidence_only_slm` — strips all `[V#]` external advisory snippets before querying the SLM
- `tavily_plus_slm` — runs the SLM on the full local + external advisory bundle
- `tavily_plus_neon` — sends the full bundle directly to Gemini 4 Neon (`--gemini-api-key` / `GCP_GEMINI_API_KEY`)
- `tavily_slm_decision1_neon` — runs SLM, routes via Gemini Decision 1 + deterministic conflict rules, and escalates to Neon on `request_deeper_review`
- `rules_only_router` — runs SLM and routes using deterministic hard escalation rules only (no Decision 1 LLM call)

## Quick Start

Validate the 30 held-out fixtures locally (offline, no server required):

```bash
python3 eval/score.py --validate-fixtures
```

Run against local `llama-server` (`-c 4096 -np 1 --chat-template-kwargs '{"enable_thinking": false}'`):

```bash
python3 eval/score.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model nextsocops-4b-it2.gguf \
  --api-key "$SLM_API_KEY" \
  --arm tavily_plus_slm
```

Run the selective routing ablation with Gemini Decision 1 and Gemini 4 Neon:

```bash
python3 eval/score.py \
  --base-url http://127.0.0.1:8080/v1 \
  --model nextsocops-4b-it2.gguf \
  --gemini-api-key "$GCP_GEMINI_API_KEY" \
  --decision-model gemini-decision-1 \
  --neon-model gemini-4-neon \
  --arm tavily_slm_decision1_neon
```
