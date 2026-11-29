# GitHub submission cleanup record

## Applied changes

The submission now contains [project scope](project-scope.md), [implementation](project-implementation.md), the [curated offline model](../distillabs-slm-nextsocops-m1/README.md), the product scorer and its tests, GitHub Pages and CI. The implementation includes the ClickHouse relay, filtered search, bulk ingest and analytics endpoints. The ledger was retired after carrying expanded-schema model training into the implementation limits. Unused shadcn scaffolding and its two direct dependencies were removed. Backup files, model binaries and the original nested workspace are ignored.

The original inventory below records the state at commit `803e930`. Its old filenames, unchecked feature descriptions and file counts are historical. The source workspace, weights and training history remain available locally. The optional unused advisory snapshot was omitted; the demo runs from its built-in case and the frozen test set. The public model download remains an owner decision. An authenticated export path and the model license notices are provided.

## Verification of the cleaned checkout

A temporary Git clone of the application sources passed 79 Rust tests (including 21 database-backed or integration-suite tests), 28 Vitest tests, Svelte checks, the static build, 24 Python tests and six Chromium scenarios. The tests used the existing local Compose services with disposable databases. All 30 product fixtures validated. The offline proof reproduced 190/208 correct applicability labels and both GGUF checksums matched the milestone record. The winning adapter download was tested with the project account. Public hosting and a general repository license remain undecided. [Model verification](../distillabs-slm-nextsocops-m1/results.md#submission-verification)

## Original audit

**Ship the application, the three files in `eval/`, and a curated copy of the offline model proof.** The main omission from a fresh clone is the proof behind the README’s headline result. The launch command points inside an ignored, independently versioned checkout. Renaming the design docs alone would leave that command broken.

Inventory taken on 2026-11-29 against main commit `803e930` and its working tree. The parent Git index contained 64 paths. The checkout occupied about 8.5 GiB on disk, including 5.4 GiB under `hackathon-mds/` and 3.0 GiB under `api/target/`. Those sizes describe local disk use. Neither directory is in the parent index. All destinations below are proposals. “Exclude” means leave out of the submission and preserve the local copy. Paths in tables are relative to the repository root unless a different base is given.

## Documentation moves

| Current file | Proposed submission path | Editorial change |
| --- | --- | --- |
| `docs/final hackathon-idea.md` (literal space after `final`) | `docs/project-scope.md` | Keep the single-team SOC problem, intended users, analyst workflow, non-goals and acceptance scenarios. Lead with the two demonstrable journeys below. Fold overlapping architecture and API details into the implementation document. Retire weekend scheduling, estimates and speculative rollout from the public overview. |
| `docs/final-impl.md` | `docs/project-implementation.md` | Turn the design into a description of the submitted revision. Cover processes, state ownership, API and worker contracts, failure handling, feature switches and test entry points. Move the historical training diary and score table into the model proof. Keep unresolved work in a short limitations section. |
| `docs/deploy.md` | Keep path | Own the clean-clone startup, model setup, provisioning, health and backup instructions here. Identify which processes Compose starts and which the operator starts. Correct the ClickHouse data-flow claims below. |
| `README.md` | Keep path | Start with what a judge can try, link the scope, implementation, deployment guide, product evaluation and offline proof. Give a working model acquisition step before the first inference command. |
| `TODO.md` | Retire from submission after reconciliation | This is a commit-by-commit development ledger. Carry genuine open items into implementation limitations or project issues. Historical steps remain accessible in Git. Remove the README roadmap link at the same time. |
| `docs/cleanup.md` | Keep for review | Maintainer handover for this cleanup. Once decisions are applied, retain in history or as an internal checklist if the public docs should describe only the submitted version. |

**Fix references in the same change.** The root README links both old design filenames (including the URL-encoded space) and the roadmap. `eval/README.md` links the old implementation filename. `TODO.md` refers to it repeatedly. The root README, deployment guide and implementation design reference the nested model workspace. Check copied model instructions and scripts for absolute laptop paths too.

## What the revised documents should say

| Subject | Evidence in this checkout | Implication for submission |
| --- | --- | --- |
| Analyst workflow | The SvelteKit queue and case page call the Axum cases, handoffs and investigations modules. Playwright exercises a two-analyst transfer, acknowledgment, revision and deep-link reload. | In scope, describe an analyst selecting findings, publishing a versioned handoff and the recipient acknowledging it. Show the manual workflow first so a reviewer can exercise it without model credentials. |
| Deployment and identity | Compose defines PostgreSQL, ClickHouse and Keycloak. The API serves the static web build, runs SQLx migrations and checks readiness. Provisioning, seeding and the investigation worker have separate Rust entry points. | Diagram the actual processes and same-origin browser/API boundary. Mark Keycloak realm settings and login examples as local demo configuration. |
| Offline model versus connected investigation | The winning local model extracts three fields, `applicability`, `evidence_ids` and `missing`, from a saved bundle. The worker integrates Tavily, KEV, distil and Gemini routing, with optional Neon review. The Rust validator also accepts richer drafts. Expanded-schema model training is still open in the roadmap. | Demonstrate offline extraction independently. Describe evidence collection and remote model calls as connected stages. Attribute the recorded scores specifically to the three-field extractor. |
| ClickHouse and analytics | Schema installation, the HTTP client and the conditional readiness ping exist. PostgreSQL holds workflow records. The working tree includes an outbox migration, relay module and enqueue calls in case, handoff and seed paths. The inspected API startup does not start that relay. The web client calls `/api/findings/ingest` and `/api/analytics/summary` without matching API routes in this snapshot. | Draw the verified storage path separately from intended replication. Mark bulk ingest, KPI reporting and relay integration as pending until exercised end to end on the submitted commit. `.env.example` opts into ClickHouse, while the Rust setting defaults to false when absent. |
| Evaluation | The model workspace reports a frozen 208-row benchmark. The parent product harness has 30 synthetic scenarios and five selectable arms. Its Tavily-labelled arms consume supplied advisory text. | Attribute each number to its dataset, model, metric and run. Report a product score only with a corresponding run. The scorer’s usable-on-sufficient count measures correct applicability on labelled cases. Human judgments about unsupported claims require separate evidence. |

## Parent repository inventory

Grouped filenames in each row share the stated directory and disposition. Preserve framework conventions, migration numbers and lockfiles.

| Directory | Files or paths | Recommendation |
| --- | --- | --- |
| Root | `.gitignore`, `.env.example`, `compose.yaml` | Keep. These define publication exclusions, example configuration and local infrastructure. Keep example values usable for local setup. |
| Root and `docs/` | `README.md`, `TODO.md`, `docs/deploy.md`, `docs/final hackathon-idea.md`, `docs/final-impl.md`, this audit | Apply the documentation moves above. |
| `api/` | `Cargo.toml`, `Cargo.lock` | Keep the binary crate manifest and resolved dependencies. |
| `api/migrations/` | `0001_workflow.sql`, `0002_investigations.sql`, working-tree `0003_clickhouse_outbox.sql` | Keep applied migration names. Review the third migration together with its implementation before submission. |
| `api/src/` | `main.rs`, `lib.rs`, `config.rs`, `db.rs`, `models.rs`, `schemas.rs`, `auth.rs`, `cases.rs`, `handoffs.rs`, `investigations.rs`, `advisories.rs`, `clickhouse.rs`, working-tree `outbox.rs` | Keep application source. Treat outbox work as an implementation change requiring integration and verification. |
| `api/src/bin/` | `provision.rs`, `seed.rs`, `worker.rs` | Keep all three executable entry points. The demo needs provisioning and synthetic seed data. |
| `api/src/providers/` | `mod.rs`, `worker_engine.rs`, `distil.rs`, `gemini.rs`, `tavily.rs` | Keep provider adapters and orchestration. |
| `api/tests/` | `common/mod.rs`, `test_auth_cases.rs`, `test_handoffs.rs`, `test_investigations.rs` | Keep integration coverage and the mock OIDC fixture. The embedded signing key in the test helper is a labelled test key. |
| `infra/` | `keycloak/nextsocops-realm.json`, `clickhouse/config.d/limits.xml`, `clickhouse/initdb.d/01_nextsocops.sql`, `clickhouse/test_infra_config.py` | Keep. Realm import, memory settings, bootstrap schema and configuration test are source inputs. |
| `web/` | `package.json`, `package-lock.json`, `tsconfig.json`, `svelte.config.js`, `vite.config.ts`, `playwright.config.ts` | Keep build, type-check and test configuration. |
| `web/` | `components.json`, `src/lib/utils.ts` | Optional cleanup pair. The shadcn generator config aliases the utility. No application source imports its `cn` helper in this snapshot. Keep both if using the generator. If retiring it, check `clsx` and `tailwind-merge` usage, update the manifest and regenerate the lockfile together. |
| `web/src/` | `app.html`, `styles.css`, `routes/+layout.ts`, `routes/+layout.svelte`, `routes/+page.svelte`, `routes/cases/[id]/+page.svelte` | Keep shell, styling and file-based routes under their current names. |
| `web/src/lib/` | `api.ts`, `api.test.ts`, `handoff-utils.ts`, `handoff-utils.test.ts`, `HandoffPanel.svelte`, `InvestigationPanel.svelte` | Keep typed client, workflow components and colocated tests. |
| `web/tests/` | `handoff.spec.ts` | Keep browser-level acceptance scenario. |
| `eval/` | `README.md`, `cases.jsonl`, `score.py` | Keep all three together at existing paths. They are usage instructions, labelled inputs and the executable scorer. The scorer resolves its default dataset relative to itself. |

**Uncommitted source at inspection.** Ten tracked files had edits, including `api/src/bin/seed.rs`, `api/src/cases.rs`, `api/src/handoffs.rs`, `api/src/advisories.rs`, `api/src/lib.rs`, `api/src/providers/distil.rs`, `web/src/lib/api.test.ts`, `web/src/lib/api.ts` and both `+page.svelte` files. Two source paths were untracked: `api/src/outbox.rs` and `api/migrations/0003_clickhouse_outbox.sql`. Review these as ongoing work. In particular, the working-tree `lib.rs` declares the new module, so publishing that edit alone would leave the crate incomplete.

## What to rescue from the nested checkout

All source paths in this section are relative to `hackathon-mds/distil-hackathon/`. The parent ignores this checkout. Inside it, Git tracks the upstream starter materials, while `nextsocops-m1/` is untracked even by the nested repository. Deleting or replacing this directory could lose the project’s only local proof files. Copy selected files out before considering any disk cleanup.

Copy the curated Milestone 1 offline extractor files from `hackathon-mds/distil-hackathon/nextsocops-m1/` into `distillabs-slm-nextsocops-m1/` at the repository root. Keep `eval/` at the repository root as the entry point for the 30-case product evaluation. In the following table, source paths are relative to `nextsocops-m1/`; destinations are relative to the **parent** repository.

| Source | Proposed destination or disposition | Reason and preparation |
| --- | --- | --- |
| `README.md`, `use-case.md` | Consolidate into `distillabs-slm-nextsocops-m1/README.md` | Record the task, label contract, limitations, model and dataset IDs, model acquisition, SHA-256, inference settings and offline commands. Link to project scope for the analyst journey. Replace both absolute `cd` examples. |
| `log.md` | Extract a dated results summary into `distillabs-slm-nextsocops-m1/results.md`; archive full diary locally | Preserve teacher, base, 2B and winning 4B comparisons, which evaluations used the platform, and which ran locally. Include hardware and timings. The recorded local 4B result is 190/208 correct applicability, with 208/208 schema-valid and median 1,605 ms. The 0.9014 student and 0.8906 teacher values are platform judge scores. |
| `job_description.json`, `test.jsonl` | `distillabs-slm-nextsocops-m1/job_description.json`, `distillabs-slm-nextsocops-m1/test.jsonl` | Frozen task/rubric and 208-row test set used by the offline proof. These copies match their `dataset-uploads/v5-it2/` counterparts byte for byte. |
| `config.yaml`, `dataset-uploads/v5-it2/train.jsonl` | `distillabs-slm-nextsocops-m1/dataset/config.yaml`, `distillabs-slm-nextsocops-m1/dataset/train.jsonl` | Root config matches v5 upload config. The v5 training file has 2,235 rows, matching the winning run record. Describe how to assemble the four dataset upload files from these paths. Review data and provenance before publication. |
| Root `train.jsonl` | Optional `distillabs-slm-nextsocops-m1/examples/seed.jsonl` | Four seed rows. Give these a distinct name if documenting how synthesis started. |
| `model-training/it2-qwen3.5-4b/input/config.yaml` | `distillabs-slm-nextsocops-m1/training/config.yaml` | Preserve the actual winning training configuration separately from the upload configuration. |
| `model-training/it2-qwen3.5-4b/run.md` and `output/metrics.json` from that run | Summarize run in `distillabs-slm-nextsocops-m1/results.md`; copy metrics to `distillabs-slm-nextsocops-m1/metrics/student-4b-it2.json` | Retain machine-readable evidence for the headline score. For teacher and 2B comparisons, copy the corresponding small metrics files from the runs cited in the summary, naming each by model, round and run. |
| `eval/offline_demo.py`, `eval/run_local_proof.sh` | `distillabs-slm-nextsocops-m1/eval/offline_demo.py`, `distillabs-slm-nextsocops-m1/eval/run_local_proof.sh` | This layout preserves the Python runner’s relative job-description lookup and wrapper’s test path. Replace the hard-coded interpreter with a configurable Python executable, document its `openai` dependency and pass the downloaded GGUF path to the wrapper. |
| `fixtures/tavily_cve_snapshots.json` | `distillabs-slm-nextsocops-m1/fixtures/tavily_cve_snapshots.json` if used in the documented demonstration | Review source attribution, excerpt reuse and contents. Identify which example uses it. The offline runner already has a built-in single-bundle example. |
| `nextsocops-4b-it2.gguf`, `nextsocops-2b-it1.gguf` | External model artifacts; link the selected model from `distillabs-slm-nextsocops-m1/README.md` | About 2.6 GB and 1.2 GB respectively. Supply a reviewer-accessible download or reproducible export procedure, artifact version and checksum. Verify redistribution terms and test access from a fresh environment before publishing a link. A private dashboard ID alone cannot reproduce the demo. |
| `my-model-4b-it2/`, `my-model-2b-it1/` | Archive outside source Git | Export directories include adapter weights, client, config and generated README. Preserve adapters externally if required for a documented export path. |
| `dataset-uploads/{v1,v2,v3,v4-it1,v5-it2}/` | Archive snapshots after extracting the selected v5 files above | Repeated copies of the dataset across iterations. Retain earlier versions outside the submission for provenance. |
| `model-training/{it1,it2}-qwen3.5-{2b,4b}/`, `model-training/analyze_slm.py` | Archive run trees once evidence is copied; promote analysis script only if used to reproduce a published metric | Includes intermediate plans, predictions and per-run outputs. Keep the exact inputs needed to recompute any breakdown that the submission quotes. |
| `teacher-evaluation/glm-r{1,2}-run-{1,2}/`, `teacher-evaluation/analyze_teacher.py` | Preserve cited baseline metrics; archive per-example predictions and analysis history | Identify the frozen round and how repeated teacher runs are combined in the reported baseline. |
| `synthgen-test/`, `synthetic-data-generation-train/` | Archive locally | Smoke and full generation runs, iteration inputs, `output/new` and parent snapshots, repeated turn-by-turn datasets, review notes, inspection scripts and empty trace/rollout files. Describe consequential filtering decisions in the model results. |
| `poll.sh`, `eval/__pycache__/` | Exclude | Job polling helper and generated Python bytecode. |

**The rest of the nested checkout.** Keep its `.git/` history, `.venv/`, `llama.cpp-src/` toolchain checkout, `.claude/skills/distil-hackathon/SKILL.md`, `.github/workflows/skill-sync.yml`, upstream `README.md`, `hackathon.md` and `examples/` out of the parent repository. The examples cover nine unrelated starter tasks plus shared scripts under `examples/tools/`. If model export depends on a shared conversion helper, record its upstream revision and invocation in the model guide. Importing the starter workflow into the product repository would add unrelated automation.

## Local files, generated outputs and ignore rules

| Path or pattern | Present at inspection | Submission treatment |
| --- | --- | --- |
| `.env`, root `.git/` | Yes | Keep actual configuration private. The parent Git directory belongs to the checkout and should also be excluded from hand-built source archives. |
| `api/target/`, `web/node_modules/`, `web/.svelte-kit/`, `web/build/` | Yes | Generated and ignored. Rebuild the web bundle before starting the API. Use source and lockfiles for the submission. |
| `web/playwright-report/`, `web/test-results/`, `*.rs.bk`, `.DS_Store` | Covered by existing ignore rules | Keep test traces, backups and OS metadata local. |
| `.venv/`, `__pycache__/`, `*.pyc`, `*.gguf`, `*.tar`, `my-model*/`, `llama.cpp-src/` | Several present inside nested checkout | Keep environments, caches, binaries and exports out of Git. Existing rules cover the observed export directory names. Preserve the narrower nested-checkout ignore rule when copying proof into `distillabs-slm-nextsocops-m1/`. |
| `nextsocops-backup.dump`, `clickhouse-*.native` | Potential output from deployment runbook | Write backups outside the checkout or add targeted ignore rules when applying cleanup. They can contain application data. |

## Submission verification order

1. Review the pending source changes and select the submission revision. Trace any claimed ClickHouse feature from UI through route, storage and tests. Update scope and implementation status against that revision.
2. Copy the curated model proof into the parent repository. Record the approved model location, checksums, dependency versions and export or download steps. Keep older runs locally until the public proof reproduces. Record license and attribution terms for code, datasets, excerpts and model artifacts where applicable; the current parent index has no license file.
3. Apply the two documentation renames, reconcile the roadmap and update readers’ entry points. Search submitted files for `final-impl`, `final hackathon`, `final%20hackathon`, `TODO.md`, `hackathon-mds` and absolute home paths. Historical references in this audit are intentional.
4. Inspect the submission manifest with `git ls-files`, outstanding files with `git status --short --ignored`, and staged changes with `git diff --cached --stat`. Confirm that selected model sources are tracked, every declared Rust module is available, and local environments, exports and backup data stay outside the manifest.
5. From a fresh clone, follow the deployment guide, build the web app, provision and seed the demo, check readiness and complete the two-user handoff. Run the API integration tests with a disposable PostgreSQL database, the ClickHouse configuration test, web checks, Vitest and Playwright against the running stack.
6. Run `python3 eval/score.py --validate-fixtures` from the root. This audit verified 30 cases, five per family. Verify the separate offline model proof from its new paths. If publishing five-arm product results, run the named configurations and record which providers actually responded, any fallbacks, the model version and dataset revision. The audit did not run inference, exercise live providers or certify the application release.
