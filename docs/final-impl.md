# NextSOCOps implementation design

- **Author** · hakmarkdev
- **Status** · Proposed
- **Source** · [NextSOCOps product PoC](final%20hackathon-idea.md)

## Overview

Build a standalone SOC application for a small team. An analyst opens a case, links findings, and can run an AI-assisted investigation. The analyst publishes a cited handoff to the assigned teammate, who reads and acknowledges a specific revision.

## The problem

Shift changes and case reassignments can leave evidence, assumptions, and follow-up actions scattered across tools. The recipient needs to reconstruct the investigation from the saved case and the author needs to know which version the recipient read. Public advisories can add context, but applicability, local observations, and unresolved questions must remain distinguishable.

## Goals

- Two analysts using distinct accounts complete the transfer in the console. The recipient can explain the assessment, supporting observations, uncertainty, and next action from the saved handoff.
- Case assignments, published revisions, and acknowledgments persist through restarts. Retries and concurrent writes preserve a single consistent history.
- Analysts can enrich a case through Tavily and get a cited draft from a distil labs SLM. Gemini Decision 1 recommends whether deeper review is needed. Gemini 4 Neon reviews escalated drafts when available.
- CVE enrichment distinguishes affected software, confirmed public exploitation, and local evidence. The analyst retains publication authority.

## Non-goals

The PoC covers one provisioned SOC team, manually entered findings, and a synthetic evaluation dataset. Live SIEM connectors, automated response, exploit reproduction, notifications, tenant administration, and production case data in hosted inference are outside scope.

## Open questions

| Item | Decision needed |
| --- | --- |
| Provider access | Confirm `distil auth` / `distil billing balance` (credits active), choose local Compose Keycloak or an existing test OIDC tenant for PoC auth, and confirm Tavily, Gemini Decision 1, and Gemini 4 Neon access before Phase 4 integration. Keep `ENABLE_NEON` configurable so analyst review handles pending Neon access cleanly. |
| Rollout policy | Approve provider retention, processing regions, and operating budget before any use of real case data. The PoC uses synthetic data. |
| Model promotion | Use the evaluation below to determine which routing configuration improves analyst outcomes within the run budget. |

## First milestone · offline SOC evidence extraction

The 1.5-day November 28–29 milestone delivers one scored student and a local inference path. The platform handles dataset generation, teacher evaluation, and training. On the laptop, a small runner reads a saved evidence bundle, submits the frozen system prompt to llama.cpp, validates the JSON response, and displays it beside the cited snippets. Pre-cache all examples, advisory excerpts, binaries, and weights. OIDC, Tavily, Gemini, and a hosted inference endpoint are outside this milestone’s runtime dependencies. [distil labs hackathon notes](../../hackathon-mds/distil-hackathon/hackathon.md)

### Selected inference machine

| Measured on November 28, 2026 | Configuration |
| --- | --- |
| Hardware | MacBook Air, model identifier Mac17,4, Apple M5, 10 CPU cores |
| Unified memory | 16 GB |
| Operating system | macOS 27.0.1 |
| Available space on the project volume | Approximately 40.5 GB (37.7 GiB), measured with `df -k .` |

Target **`Qwen3.5-2B`** (~15 GB conversion budget) first, and also train/convert **`Qwen3.5-4B`** (~25 GB conversion budget): the measured ~40.5 GB (37.7 GiB) free space supports both local conversions when intermediate `my-model-merged/` and `my-model-f16.gguf` files are deleted immediately after `llama-quantize`. Recheck free space before converting 4B if additional artifacts remain on disk. The training jobs run on the distil labs platform.

**Offline proof status · verified (Nov 28–29, 2026).** Both `Qwen3.5-2B` (Iteration 1, SLM `86ea4a59-06cc-4c00-8eb5-271d56b7e87a`, `1.2 GB` `Q4_K_M`, `sha256: bad539576f75b67335d76b7e7c6e1ab8a6f8ae85164419d5cebb9d4bf3a8326e`) and winning `Qwen3.5-4B` (Iteration 2, Dataset `dabefaa3-8bf7-4677-866b-cae97581f430`, SLM `2865a627-f880-4121-b400-080236f3f24b`, `2.6 GB` `Q4_K_M`, `sha256: 158a18c7ac27931966634b2f678f49df8c510205224cbf1840826a2d90e7df0d`) were converted with `llama.cpp` `b12774` and verified offline on loopback (`127.0.0.1:8080`, `-c 4096 -np 1 --chat-template-kwargs '{"enable_thinking": false}'`). Both pass the F3+V1 missing-version proof (`unknown`, `["F3","V1"]`, `["installed version"]`). On the frozen 208-row independent test set (`test.jsonl` `sha256: 0346640ec6fd6059`), `Qwen3.5-4B` beats the `zai.glm-5.3-low-thinking` teacher on platform `llm-as-a-judge` (`0.9014` vs `0.8906`) and scores locally `208/208` valid JSON, `0` invented IDs, `190/208 (91.3%)` applicability, `p50 = 1,605 ms` / `p95 = 2,341 ms` (`Qwen3.5-2B`: `179/208 (86.1%)` applicability, `p50 = 489 ms` / `p95 = 789 ms`). Full lineage and command logs are recorded in `hackathon-mds/distil-hackathon/nextsocops-m1/log.md`.

**Model contract.** Inputs are short identified snippets containing an observed product/version and vendor criteria. Output exactly three keys: `applicability` (`affected`, `unaffected`, or `unknown`), `evidence_ids` (IDs from the bundle), and `missing` (short strings, empty when sufficient). Keep `missing` strictly for missing local asset/configuration facts: pure external source disagreements yield `applicability: "unknown"` and `missing: []` unless a specific local fact (such as build number or enabled module) would resolve the tie. End `task_description` with `"Output JSON only."` An analyst can read the citations before acting. For a fictional product, the following proposed seed rows illustrate the required contract. Confirm them with the team before training.

| Synthetic input | Expected JSON |
| --- | --- |
| F1 records version 2.1. V1 lists 2.1 as affected. | `{"applicability":"affected","evidence_ids":["F1","V1"],"missing":[]}` |
| F2 records version 2.2. V1 explicitly lists 2.2 as fixed. | `{"applicability":"unaffected","evidence_ids":["F2","V1"],"missing":[]}` |
| F3 identifies the product without its version. V1 lists 2.1 as affected. | `{"applicability":"unknown","evidence_ids":["F3","V1"],"missing":["installed version"]}` |
| F4 records version 2.1. V1 lists 2.1 as affected; V2 lists 2.1 as unaffected. | `{"applicability":"unknown","evidence_ids":["F4","V1","V2"],"missing":[]}` |

1. **Saturday setup.** Record the task, approved training examples, costly errors, available data, laptop chip/RAM/free disk, and budget in `use-case.md` and the run log. Check distil CLI version, update, authenticate, install its skill, check balance (`distil billing balance`), and install `llama.cpp` (`brew install llama.cpp`). Prepare the Python 3.12 environment (`uv venv --python 3.12 .venv`) for `merge.py` and local scoring. Use the distil-cli run layout under `hackathon-mds/distil-hackathon/nextsocops-m1/`. Record the actual available distil labs balance from `distil billing balance` as the experiment budget ceiling across teacher evaluation, generation, and training. Price each job with `--dry-run` and reserve its cost before submission, including parallel jobs. Track settled charges and outstanding reservations in the run log. Skip jobs whose maximum charge cannot fit within the remaining budget.
2. **Establish the reference.** Put the four seeds in `train.jsonl`. Generate 100–150 separate test rows spanning missing versions, conflicting advisories, fixed releases, and insufficient evidence. Review 15–20 together. Evaluate the teacher twice in parallel per prompt round, up to three rounds. Compare means against the within-round score gap. Keep the best prompt and freeze it, the judge rubric, and the test split. Use the same frozen inputs for both students.
3. **Train the JSON task.** Set `base.task=question-answering`, `synthgen.output_is_json: true`, graded `llm-as-a-judge`, and both teacher and judge to `zai.glm-5.3-low-thinking`. Use `llm_num_parallel_requests=32`, two epochs, per-device batch 4, accumulation 4, and learning rate 2e-4. Set 1–3 mutators weighted to the test mix and a validator that re-derives the label and rejects invented IDs, unsupported applicability, or non-local items in `missing` on pure conflicts. Smoke 128 rows before each generation. Inspect them, then generate 1,500 training rows. Train `Qwen3.5-2B` and `Qwen3.5-4B` concurrently on the platform, confirming disk space (~15 GB for 2B, ~25 GB for 4B) before each local conversion.
4. **Iterate on measured errors.** Add 300–700 rows for the dominant failure mode and keep the cumulative training set at or below 3,000. Change one experimental factor per iteration. Log the weekend skips for blind smoke review and the training memory smoke. Reinstate them for poor generated rows or untested memory conditions respectively. Stop at teacher parity within noise, two flat iterations, budget exhaustion, or the Sunday-morning training cutoff.
5. **Verify offline.** On Saturday evening, download the first trained adapter (`2B` first) and its matching base model. Merge using `examples/tools/merge.py`, convert to GGUF, quantize to `Q4_K_M`, delete the merged folder and f16 file, and start `llama-server` with its chat template and thinking disabled. Run `eval/offline_demo.py` (with structural JSON comparison rather than raw string exact match), compare local and platform outputs, and record any quantization regression. Repeat for the selected winning model (`2B` or `4B`) Sunday morning. In the five-minute demonstration, turn off the network and process a fresh saved bundle. Show its citations, measured latency, student and teacher scores, model sizes, and a successful and unsuccessful iteration where observed.

Run Milestone 1 inside `hackathon-mds/distil-hackathon/nextsocops-m1/` with `use-case.md`, the CLI run log and dataset artifacts (`job_description.json`, `config.yaml`, `train.jsonl`, `test.jsonl`), and `eval/offline_demo.py` for local inference and structural JSON validation. Record the winning dataset/model IDs, `llama.cpp` build, quantization, and test-set digest so a second laptop can reproduce the result, then carry the frozen prompt, fixtures, and scoring logic into the new NextSOCOps repo's `eval/` in Step 5.

## Critical user journeys

| Journey | Given | When | Then |
| --- | --- | --- | --- |
| Shift handoff | Analyst A can write a case and B is its active assignee | A publishes revision 1 and B opens **My cases** | B reads the saved record and acknowledges revision 1. A sees the receipt after reload. |
| CVE investigation | The case contains a finding with a public CVE ID | A approves the visible public query | Tavily returns advisory candidates. The console shows source-backed applicability, exploitation context, and unknowns. The SLM drafts an assessment and Gemini can flag gaps. A chooses what to publish. |
| Correction and reassignment | A published revision has been read or the case changes assignee | A publishes a replacement for the current assignee | The new revision awaits acknowledgment, and history retains the earlier revision and its receipt. |
| Provider outage | The case remains accessible while AI assistance is degraded | A opens a failed or partially completed run | The console shows the available evidence and stage status. A can publish a manual handoff. |

## Technical plan

```text
Browser → NextSOCOps API → PostgreSQL
                   ↕             ↕
                  OIDC      Investigation worker
                                  → Tavily Search
                                  → distil labs SLM
                                  → Gemini Decision 1
                                  → Gemini 4 Neon when escalated
```

Use Rust with Axum and Tokio for the REST API, SQLx with versioned SQL migrations for PostgreSQL, and SvelteKit with TypeScript for the browser console. Use Tailwind CSS for styling and add shadcn-svelte components as the queue, dialogs, and forms need them. Deploy a web/API service and one worker process behind a single browser origin. The proposed PoC uses PostgreSQL for durable investigation jobs to keep deployment to one datastore. All provider keys stay server-side. NextSOCOps owns its schema, API, and deployment.

### Identity and data model

Use OIDC authorization code flow with PKCE, state, and nonce. Bind sessions to internal members using issuer and subject. Store a random opaque session token in a `Secure`, `HttpOnly`, `SameSite=Lax` cookie (allowing external IdP redirect callbacks) and only its hash server-side. Recheck member activity and team on requests; reject inactive members (`active = false`) with `401`/`403`. Use an `X-CSRF-Token` header and `Origin` validation for authenticated mutations, returning `403` on mismatch. Provision members and roles through an operator command. Enforce team boundaries in the API and enforce same-team references in PostgreSQL via `UNIQUE (team_id, id)` keys on `members`, `cases`, and `findings` with composite foreign keys on `cases` and `case_findings` (carry `team_id` in `case_findings`). Enforce `active = true` for assignment under the case/team lock at write time.

| Table | Contract |
| --- | --- |
| `teams`, `members`, `sessions` | One provisioned team, unique issuer/subject identity, `reader` or `analyst` role, active flag, and expiring sessions. |
| `cases` | UUID, team, title (≤ 200 chars), priority (`low`, `medium`, `high`, `critical`), `open` or `closed` status, creator, optional active same-team `current_assignee`, timestamps. Closed cases reject new mutations (`409`). |
| `findings`, `case_findings` | Finding UUID, team, source label (≤ 120 chars), observed UTC time, summary (≤ 2,000 chars), optional source reference (≤ 500 chars), and optional typed public `cve_id` (`^CVE-\d{4}-\d{4,}$`). Unique same-team case/finding links. |
| `handoff_revisions` | Primary key on `(case_id, revision)` and unique `(case_id, request_id)`. Store author, recipient, publish time, canonical JSON request digest (sorted keys, preserved citation order), validated JSON payload (`confidence_level` in `low`, `medium`, `high`), and optional acknowledgment actor/time. Publication fields are immutable. |
| `investigation_runs` | Case, requester, request ID, approved structured query inputs, selected finding IDs, status, stage, lease token/expiry, timestamps, structured `enrichment` (KEV status, affected/fixed versions, vendor mitigation, disagreements, retrieval times), `draft`, `review_recommendation`, `critique`, `stage_outcomes`, sanitized `failure_reason`, and model/prompt versions. Unique `(case_id, request_id)`. |
| `investigation_sources` | Run and stable source ID, validated `https://` public URL, title, bounded excerpt, UTC retrieval time, and advisory classification. |
| `case_events` | Case, actor, optional revision, event type, and UTC timestamp. Insert alongside assignment, link/detach, close/reopen, publication, and acknowledgment in the same transaction. |

Use UTC for stored timestamps. Keep revisions and receipts while the case exists. Citation display resolves current access and linkage: if a finding is detached or inaccessible, replace its finding metadata (`source_label`, `summary`, `source_reference`) with an unavailable marker without leaking finding details, while keeping the author's published observation text visible.

### HTTP and concurrency contracts

| Endpoint | Request and result |
| --- | --- |
| `GET /healthz`, `GET /readyz` | Unauthenticated liveness check and PostgreSQL readiness check (`200` / `503`). |
| `GET /api/auth/login`, `GET /api/auth/callback`, `POST /api/auth/logout` | Start OIDC PKCE login, validate state/nonce/code and set session cookie, or revoke the current session (CSRF-protected). |
| `GET /api/session` | Return member ID, display name, role, and CSRF token for the current session. |
| `GET /api/cases?assignee=me`, `GET /api/cases/{id}` | Filter visible queue rows (`assignee=me\|all\|unassigned\|{member_id}`, `status=open\|closed`) or fetch case detail (including linked findings and events). Use a stable cursor ordered by `(updated_at DESC, id DESC)`, bumping `updated_at` on case, assignment, link/detach, handoff, and acknowledgment writes. |
| `POST /api/cases`, `PATCH /api/cases/{id}`, `PATCH /api/cases/{id}/assignee` | Create an open case from title and `priority` (`low`, `medium`, `high`, `critical`). `PATCH /api/cases/{id}` closes or reopens a case (`status`: `open` or `closed`). Assignment takes an active same-team member ID and `expected_assignee_id`, including `null`. |
| `POST /api/findings`, `GET /api/findings`, `PUT /api/cases/{id}/findings/{finding_id}`, `DELETE /api/cases/{id}/findings/{finding_id}` | Create or list team findings, idempotently link a finding to an open case, or detach a finding under the case lock. |
| `GET /api/cases/{id}/handoff`, `GET /api/cases/{id}/handoff/history` | Return current revision or `null` and history newest first. History uses an exclusive revision cursor and default page size 20. |
| `POST /api/cases/{id}/handoff` | Accept `request_id` UUID, `expected_revision` (`0` for first publication), displayed `recipient_id`, and validated payload. Return `201` for a publication and `200` for an identical author retry. |
| `PUT /api/cases/{id}/handoff/{revision}/acknowledgment` | Return the stored actor, timestamp, and revision. Only the addressed active current assignee can create the receipt. |
| `POST /api/cases/{id}/investigations`, `GET /api/cases/{id}/investigations/{run_id}` | Accept `request_id` UUID, selected finding IDs, approved structured query inputs (`cve_id` or controlled `topic_id` + `product_slug`), and client-displayed query digest/text for server verification. Return `202` with the run ID and status. Read status, `stage_outcomes`, `failure_reason`, available sources, `enrichment`, `draft`, and `critique` through the GET. |

Use `401` for missing/inactive authentication, `404` for inaccessible resources, `403` for disallowed actions on visible resources (including CSRF/origin mismatch or acknowledgment by a non-addressed member), `409` for state conflicts, `422` for invalid inputs/enums/caps, and `429` when the team investigation queue cap is exceeded. Readers can view cases and findings. Analysts can create, close/reopen, link/detach, assign, investigate, and publish within the team. An assigned active reader or analyst can acknowledge their addressed handoff.

A handoff requires `assessment`, `confidence_level` (`low`, `medium`, `high`), `confidence_rationale`, `next_action`, `open_questions` (`0–20` items), and `1–20` distinct case-linked finding citations with observations. Cap every text field (`assessment`, `confidence_rationale`, `next_action`, each open question, each citation observation) at 2,000 characters. Check linked finding membership and non-null active `current_assignee` under the same case lock used by link/detach and assignment mutations (`409` if unassigned or closed). Show handoff state as **Awaiting acknowledgment**, **Acknowledged**, or **Recipient changed**, with the reassignment state taking precedence.

Serialize assignment, link/detach, close/reopen, publish, and acknowledge on the `cases` row (`SELECT ... FOR UPDATE`). Check an authenticated, authorized author retry before comparing `expected_revision` and `recipient_id`: equal `request_id` with an identical canonical request digest and actor returns `200`, whereas equal `request_id` with a different body or actor returns `409`. On a `409` stale-revision or reassignment conflict, the console preserves the author's draft, reloads current case state, and **mints a fresh `request_id` UUID** before resubmitting (reusing the old `request_id` with updated fields triggers `409`). For acknowledgment: if the actor already owns the stored receipt on that revision, return `200` even after a new revision or reassignment; if `actor != revision.recipient_id`, return `403`; otherwise, if the revision is superseded, the case is closed, or `case.current_assignee_id != actor`, return `409`. Write the receipt and event in the same transaction. Keep server-authored states and errors out of editable fields.

### Investigation execution

1. **Queue and claim.** Normalize the analyst-approved structured inputs and verify case access, open status, and linked findings. Replay an identical request (`202` with existing run) for the same actor/case/`request_id`; reject conflicting reuse with `409`. Allow up to two active (`running`) runs per team and cap the `queued` backlog at ten (`429`). Wake the worker via PostgreSQL `LISTEN/NOTIFY` with a 2-second poll fallback. At claim time, acquire a `SELECT ... FOR UPDATE` lock on the `teams` row (or `pg_advisory_xact_lock` on `team_id`) before counting active runs and claiming the oldest queued job with `FOR UPDATE SKIP LOCKED`, issuing a fresh `lease_token` and `lease_expires_at = now() + 75s` (covering the 60s execution budget, or renew via heartbeat). Gate every stage persistence `UPDATE` on `WHERE id = $1 AND lease_token = $2 AND status = 'running'` and abort cleanly if 0 rows match. A reconciler marks expired `running` jobs `failed` with `failure_reason = 'lease_expired'`. The analyst can start a new run without altering the previous record.
2. **Build the public query.** Use an analyst-approved public CVE ID (`^CVE-\d{4}-\d{4,}$`) or `topic_id` + `product_slug` selected from a server-owned controlled list. Construct the exact outbound query server-side, reject requests whose approved query preview does not match the server-constructed query, and recheck requester access and `active` status before provider stages. Before sending case findings to external models, run a deterministic privacy filter on `summary` fields to redact/reject RFC1918/internal IPs, hostnames, emails/account identifiers, credentials, and private URLs; keep asset versions and raw event data local. Erase operational payloads from logs.
3. **Retrieve sources.** Run at most three Tavily requests concurrently (`tokio::join!`) with at most five results per request and generated answers disabled. Allowlist official vendor and public advisory domains. Validate `https://` scheme and allowlisted domain on ingestion and omit unsupported links. Save bounded excerpts as untrusted data. The application has no arbitrary URL fetch, and model output cannot initiate another search.
4. **Enrich CVEs.** Associate each claim about affected versions, fixed versions, vendor mitigation, or reported exploitation with its source and retrieval timestamp. Use the vendor's published version criteria and compare inside NextSOCOps only when the product/version format and applicable conditions are understood; otherwise return **Unknown** and ask the analyst to verify. Surface disagreements explicitly. Represent KEV as `listed`, `not_listed_as_of_check`, or `unverified` using a pinned single-URL fetch and cached lookup (30-minute TTL) of CISA's official KEV JSON catalog (`https://www.cisa.gov/sites/default/files/feeds/known-exploited-vulnerabilities.json`, without enabling arbitrary URL fetching): emit `listed` or `not_listed_as_of_check` when the cached catalog check succeeds, and fall back to `unverified` (or `listed` if an authoritative CISA KEV Tavily result confirms it) when the direct catalog check is unavailable. Retain a separate case observation for possible local exploitation.
5. **Draft with the SLM.** Assign stable short IDs to sanitized findings and external excerpts. Milestone 1 delivers the 3-key weekend extractor (`applicability`, `evidence_ids`, `missing`); for the full Phase 4 product, train and run **one expanded-schema distil SLM** (returning `applicability` plus `observations`, `hypotheses`, `unknowns`, and `suggested_verification_actions`) so the worker stays within the 60-second budget with a single SLM call. Use the trained prompt and generated client, and validate the returned structured draft before presentation. Observations and hypotheses reference supplied evidence IDs, open questions describe missing information, and suggested verification actions remain proposals. Invalid ID or schema suppresses the draft. A valid insufficient-evidence response displays its reason and leaves manual drafting available.
6. **Route and critique.** Gemini Decision 1 selects `show_draft`, `request_deeper_review`, or `insufficient_evidence`. Deterministic conflict flags and explicit analyst review requests escalate independently of the recommendation. When `ENABLE_NEON=true` and an escalated draft is valid, Gemini 4 Neon returns claim IDs, supporting or conflicting evidence IDs, gaps, and suggested corrections; when `ENABLE_NEON=false` or Neon is unavailable, mark the run `needs_review` for manual analyst review. Validate references and show the critique alongside the draft. Both model calls receive sanitized inputs and have no tools.
7. **Finish and recover.** Use a 60-second execution budget from claim time (`claim_time + 60s`), bounding each stage by `min(stage_cap, remaining_budget)` (e.g., Tavily 10s, SLM 20s, Decision 1 10s, Neon 20s) so early stages do not starve escalated review. Store stage results and `stage_outcomes` as they finish. Use `complete` for the finished path, `needs_review` for an abstention, invalid draft, or degraded review stage, and `failed` (with a sanitized `failure_reason`) when no useful result is available. Keep available sources, enrichment, and a validated draft visible on provider failure. The console renders analyst and provider text as plain text (banning `{@html}`), enforces `https://` on rendered source links, and preserves publication drafts across conflicts.

[Tavily Search](https://docs.tavily.com/documentation/api-reference/endpoint/search) · [NVD vulnerability details](https://nvd.nist.gov/vuln/Vulnerability-Detail-Pages) · [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) · [distil labs training](https://www.distillabs.ai/docs/build/model-training/) · [distil labs inference](https://www.distillabs.ai/docs/deployment/inference/) · [Gemini Decisions API](https://blog.google/innovation-and-ai/technology/developers-tools/gemini-decisions-api/) · [Gemini 4 Neon](https://deepmind.google/models/model-cards/gemini-4-neon/)

## Alternatives considered

| Alternative | Trade-off and disposition |
| --- | --- |
| Manual-only handoff | Useful as the reference workflow and outage fallback. It cannot measure the value of public enrichment or assisted drafting. |
| Always call Neon | Simpler routing and a useful evaluation arm. Selective review offers a way to bound model calls and should earn its place with measured results. |
| Rules-only routing | Deterministic and inexpensive. Retain it as an evaluation baseline and enforce hard escalation rules in all arms. |
| Separate broker | Useful if higher volume needs independent scaling and delivery controls. A PostgreSQL-backed queue fits the proposed single-team PoC and keeps the initial deployment small. |

## Non-functional requirements

- Inspect tenant boundaries, privacy filters, CSRF, and idempotency in integration tests. Provider output remains advisory. Only an explicit authenticated analyst request can publish.
- Emit structured run ID, stage outcome, duration, model version, request count, and error category. Keep credentials, case text, outbound payloads, and excerpts out of application logs. Review vendor-side logging separately.
- Deploy with additive migrations, persistent PostgreSQL, and a per-provider enable switch. If AI fails after rollout, disable new investigation submissions and retain read access to existing cases and handoffs. Validate backup and restore before loading real records.

### Stack decisions by milestone

| Decision | Proposed default and reason |
| --- | --- |
| Offline model delivery | Keep Python for distil CLI support scripts, evaluation, and the JSON demo runner. Call llama.cpp on loopback with frozen fixtures. This milestone can ship before the database, identity provider, or web console. |
| Product deployment | Build SvelteKit with `@sveltejs/adapter-static` (`fallback: 'index.html'`, `ssr = false` in `web/src/routes/+layout.ts`). Serve assets and the REST API from one HTTPS origin; Axum serves `index.html` only for non-`/api/*` GET routes so missing API paths still return JSON `404`. Axum owns OIDC callbacks, sessions, CSRF checks, and case permissions. Frontend tooling runs at build time. |
| Data and jobs | Run PostgreSQL locally in Compose for development. Use the same database engine in integration tests and deployment. SQL transactions protect handoff revisions and acknowledgments. A separate Rust worker claims investigation rows with short transactions, releases the connection during provider calls, and persists results against its lease. |
| Model boundary | Keep training and model scoring in Python. For local inference the Rust worker calls llama-server over HTTP with the frozen prompt and evaluated settings. Before changing the inference adapter, compare its outputs against the Python runner on frozen examples. |
| First deployment choices | Select the OIDC issuer, the PostgreSQL host with persistent storage and restore capability, and the host for the model endpoint. On a single laptop the worker can use loopback. In containers configure a private reachable model URL and keep its credentials server-side. |

[Axum](https://docs.rs/axum/latest/axum/) · [SQLx](https://docs.rs/sqlx/latest/sqlx/) · [SvelteKit static adapter](https://svelte.dev/docs/kit/adapter-static) · [shadcn-svelte](https://www.shadcn-svelte.com/docs)

## Detailed Implementation Plan

The paths below belong to a **new NextSOCOps repository**. This draft defines the implementation and does not scaffold application code.

| Order | Files to create | Contract and completion |
| --- | --- | --- |
| 1. Foundation | `README.md`, `.env.example`, `compose.yaml`, `api/Cargo.toml`, `api/Cargo.lock`, `api/src/lib.rs`, `api/src/main.rs`, `api/src/config.rs`, `api/src/db.rs`, `api/src/auth.rs`, `api/src/bin/provision.rs` | Define startup, dependencies, DB transactions, OIDC/session/CSRF handling, provider settings (`ENABLE_NEON` flag), local Compose Keycloak (or configured OIDC tenant), health endpoints (`/healthz`, `/readyz`), and the operator provisioning command. Verify separate browser sessions. |
| 2. Cases and handoffs | `api/src/models.rs`, `api/src/schemas.rs`, `api/migrations/0001_workflow.sql`, `api/src/cases.rs`, `api/src/handoffs.rs`, `api/src/bin/seed.rs` | Store team-scoped records and serialize assignment, linking, publish, and receipt writes. Provide a seed command with fictional account and CVE scenarios. |
| 3. Console | `web/package.json`, `web/package-lock.json`, `web/tsconfig.json`, `web/vite.config.ts`, `web/svelte.config.js`, `web/components.json`, `web/src/app.html`, `web/src/routes/+layout.ts`, `web/src/routes/+layout.svelte`, `web/src/lib/api.ts`, `web/src/routes/+page.svelte`, `web/src/routes/cases/[id]/+page.svelte`, `web/src/lib/HandoffPanel.svelte`, `web/src/styles.css` | Implement typed case requests, same-origin auth, queue, assignment, linked evidence, publish form, read-only view, history, and acknowledgment. Support draft retention and fresh `request_id` generation on conflict. |
| 4. AI and CVEs | `api/migrations/0002_investigations.sql`, `api/src/investigations.rs`, `api/src/bin/worker.rs`, `api/src/advisories.rs`, `api/src/providers/tavily.rs`, `api/src/providers/distil.rs`, `api/src/providers/gemini.rs`, `web/src/lib/InvestigationPanel.svelte` | Add lease-based runs, stage budgets, public query approval, pinned CISA KEV catalog cache, single expanded-schema distil SLM integration, advisory provenance, schema checks, escalation, and side-by-side critique. Exercise provider errors locally with mocks. |
| 5. Evaluation and release | `eval/README.md`, `eval/cases.jsonl`, `eval/score.py`, `api/tests/test_auth_cases.rs`, `api/tests/test_handoffs.rs`, `api/tests/test_investigations.rs`, `web/playwright.config.ts`, `web/tests/handoff.spec.ts`, `docs/deploy.md` | Document provider access and environment configuration, port Milestone 1 prompt/fixtures/structural scorer into `eval/`, train and score against held-out cases, run integration and browser checks, and verify migration, restart, and restore. |

### Verification and promotion

| Check | Pass condition |
| --- | --- |
| Build and integration | Run `cargo test` from `api/` against a migrated test PostgreSQL instance. From `web/`, run `npm ci`, `npm run check`, and `npm run build`. Confirm a deep-linked case route survives reload, and Playwright exercises two separate accounts. |
| State correctness | Saved case, handoff history, and receipts survive restart. Concurrent publication creates one revision. Replays preserve the original record and do not append duplicate events. Reassignment and unauthorized requests cannot create receipts. |
| CVE correctness | Pinned fixtures cover affected and fixed versions, unknown configuration, conflicting sources, and a missing catalog result. A KEV listing never becomes a claim of local compromise. |
| Provider robustness | Simulate timeouts, invalid schemas, unknown citation IDs, injected instructions in excerpts, expired leases, and unavailable Neon. None of those inputs trigger an extra search, unauthorized egress, or a case mutation. A manual handoff stays available. |
| Model quality | For later product-level evaluation, use a separate set of 30 held-out synthetic cases split by scenario family. Target at least 95% schema-valid primary SLM responses, 90% of candidate drafts free of unsupported material claims, zero surfaced unknown citations, and a usable draft on at least 80% of cases labeled sufficient by an analyst. Count abstentions and fallback responses separately. |
| Component contribution | Blind-review the same cases with evidence-only SLM, Tavily plus SLM, Tavily plus Neon, and Tavily plus SLM with Decision 1 and selective Neon. Use the same retrieved sources where relevant. Compare Decision 1 with a rules-only router. Record missed material facts, citation support, correction time, cost, and p50/p95 latency. |

Use synthetic training fixtures separated from the held-out scenario families before generating variants. Pin the trained model, generated client, and prompt. Verify hosted primary-model attribution before crediting a result to the SLM. The recipient's ability to reconstruct the handoff and the recorded publication-to-acknowledgment time are the product evaluation measures.

### Estimate and rollout

For the full product beyond the weekend milestone, keep the source estimate of **21–34 engineering days** for one contributor familiar with Rust, SQL, and Svelte, with provider and identity access. Allocate 3–5 days to foundation, 2–3 to case intake, 3–4 to handoff backend, 2–4 to UI, 3–5 to Tavily and the worker, 4–6 to training and evaluation, 2–4 to Gemini routing and critique, and 2–3 to release verification. The estimate excludes provider charges and training wait time.

First deliver the manual case and handoff path. Then enable the synthetic AI workflow in an isolated deployment and evaluate it against the manual baseline. Keep production case data outside the PoC pending a separate rollout decision.

*Drafted with EGM*
