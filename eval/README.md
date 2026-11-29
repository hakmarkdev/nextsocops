# NextSOCOps Product Evaluation Harness

Evaluates NextSOCOps CVE applicability extraction and investigation routing on **30 held-out synthetic cases** (`cases.jsonl`) split evenly across 6 scenario families (5 per family):

1. `affected` — local installed version matches vendor affected range
2. `unaffected_fixed` — local installed version matches or exceeds vendor fixed release
3. `unaffected_distro_backport` — Linux distro security advisory (`USN`/`RHSA`/`DSA`) supersedes upstream semver range
4. `unknown_missing_version_kev` — CISA KEV active exploitation advisory, but local installed version is omitted (must abstain with `unknown` + `missing`)
5. `unknown_missing_config` — version matches, but applicability requires an unobserved local configuration/module
6. `unknown_conflicting_or_unrelated` — conflicting advisories or unrelated/criteria-less excerpts (`unknown`, `missing: []`)

## Target Quality Thresholds ([docs/final-impl.md](../docs/final-impl.md))

- **Schema validity:** >= 95% valid JSON matching the strict contract
- **Zero invented citations:** 0 surfaced unknown evidence IDs
- **Unsupported material claims:** >= 90% of drafts free of unsupported claims
- **Usable drafts:** >= 80% on cases labeled sufficient by an analyst

## Ablation Arms

`score.py` supports comparing the 5 ablation arms defined in the specification:

- `evidence_only_slm`
- `tavily_plus_slm`
- `tavily_plus_neon`
- `tavily_slm_decision1_neon`
- `rules_only_router`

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
  --arm tavily_plus_slm
```
