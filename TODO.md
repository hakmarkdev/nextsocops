# NextSOCOps — Track B Implementation TODO (Commit-by-Commit)

Source specification: [docs/final-impl.md](docs/final-impl.md)

Every phase and sub-bullet below maps to **one atomic Conventional Commit**. Check off each item immediately after its commit is verified and recorded.

---

## Completed Baseline (Milestone 1)

- [x] Offline SOC CVE applicability extractor (`Qwen3.5-4B` `2865a627`, `0.9014` vs `0.8906` teacher, `2.6 GB` `Q4_K_M`, M5 `p50 = 1,605 ms` with `-c 4096 -np 1`; `Qwen3.5-2B` `86ea4a59`, `1.2 GB`, `p50 = 489 ms`) verified in `hackathon-mds/distil-hackathon/nextsocops-m1/`.

---

## Phase 0 — Repo Setup & Documentation Sync

- [x] `chore: initialize git repository and root ignore rules`
  - Initialize Git in repo root, expand `.gitignore` for Rust (`api/target/`), Node/SvelteKit (`web/node_modules/`, `web/build/`, `web/.svelte-kit/`), Playwright artifacts, and `hackathon-mds/` scratch/nested repo handling.
- [x] `docs: record verified Milestone 1 offline proof in final-impl.md`
  - Update `docs/final-impl.md` L49 from `Offline proof status · pending` to `Verified` with winning Dataset ID (`dabefaa3-8bf7-4677-866b-cae97581f430`), SLM ID (`2865a627-f880-4121-b400-080236f3f24b`), `llama.cpp` build (`b12774`), `Q4_K_M` SHA256 digests, scores, and M5 latencies.
- [x] `docs: add commit-by-commit Track B roadmap in TODO.md`
  - Commit this `TODO.md` checklist as the tracked execution plan.
- [x] `chore(env): add root README.md and .env.example with provider configuration`
  - Document local setup, OIDC choice (Compose Keycloak default), `ENABLE_NEON=false` default, `TAVILY_API_KEY`, `GCP_GEMINI_API_KEY`, and local `llama-server` (`-c 4096 -np 1`) URL.

---

## Phase 1 — Foundation (Compose, Rust/Axum, OIDC, Sessions & CSRF)

- [x] `chore(infra): add compose.yaml with PostgreSQL and local Keycloak OIDC realm`
  - Add persistent PostgreSQL 16 service and local Keycloak container with pre-imported realm (`nextsocops`), PKCE client, 2 test `analyst` users, and 1 `reader` user.
- [x] `chore(api): scaffold Rust Axum workspace, config, and SQLx database pool`
  - Create `api/Cargo.toml`, `api/Cargo.lock`, `api/src/lib.rs`, `api/src/main.rs`, `api/src/config.rs`, `api/src/db.rs` with typed env config (`ENABLE_NEON`, OIDC, DB, provider URLs) and structured tracing (redacting payloads/secrets).
- [x] `feat(api): add /healthz liveness and /readyz PostgreSQL readiness endpoints`
  - Expose unauthenticated `GET /healthz` (`200`) and `GET /readyz` (`200` / `503` on DB connectivity failure).
- [x] `feat(auth): implement OIDC PKCE login, session cookies, and CSRF/Origin protection`
  - Implement `api/src/auth.rs`: `GET /api/auth/login`, `GET /api/auth/callback`, `POST /api/auth/logout`, `GET /api/session`; PKCE + state + nonce validation; server-hashed opaque session tokens in `HttpOnly`, `SameSite=Lax` cookies; `active = true` recheck; `X-CSRF-Token` + `Origin` enforcement (`403` on mismatch).
- [x] `feat(cli): add operator provision binary for team and OIDC member bindings`
  - Create `api/src/bin/provision.rs` to create/idempotently update the SOC team and bind OIDC `issuer` + `subject` identities to `analyst` or `reader` roles.

---

## Phase 2 — Cases, Findings & Shift Handoffs Backend

- [x] `feat(db): add 0001_workflow.sql migration for teams, cases, findings, handoffs, and events`
  - Create `api/migrations/0001_workflow.sql` with `teams`, `members`, `sessions`, `cases`, `findings`, `case_findings`, `handoff_revisions`, and `case_events`, enforcing `UNIQUE (team_id, id)` composite foreign keys, 2,000-char text caps, enum checks, and `^CVE-\d{4}-\d{4,}$` format check.
- [x] `feat(api): add domain models and validated request/response schemas`
  - Implement `api/src/models.rs` and `api/src/schemas.rs` for cases, findings, handoff payloads (`confidence_level`, `1–20` distinct citations, `0–20` open questions), cursor pagination tokens, and structured error responses (`401`/`403`/`404`/`409`/`422`/`429`).
- [x] `feat(cases): implement case intake, queue pagination, assignment, and finding link endpoints`
  - Implement `api/src/cases.rs`: `GET/POST /api/cases`, `GET/PATCH /api/cases/{id}`, `PATCH /api/cases/{id}/assignee` (with `expected_assignee_id`), `POST/GET /api/findings`, `PUT/DELETE /api/cases/{id}/findings/{finding_id}` with `(updated_at DESC, id DESC)` cursor pagination and `SELECT ... FOR UPDATE` serialization.
- [x] `feat(handoffs): implement serialized handoff publication, history, and acknowledgment receipts`
  - Implement `api/src/handoffs.rs`: `GET/POST /api/cases/{id}/handoff`, `GET /api/cases/{id}/handoff/history` (exclusive revision cursor, page size 20), and `PUT /api/cases/{id}/handoff/{revision}/acknowledgment` with canonical JSON digest idempotency (`201`/`200`/`409`), receipt precedence (`200`/`403`/`409`), detached-citation masking, and transactional `case_events`.
- [x] `feat(cli): add seed binary with synthetic account-compromise and CVE scenarios`
  - Create `api/src/bin/seed.rs` seeding the fictional compromised-account case (suspicious link click + unusual sign-in + mailbox forwarding rule + unrelated backup finding) and 4 CVE scenarios.

---

## Phase 3 — SvelteKit Browser Console (`web/`)

- [x] `chore(web): scaffold SvelteKit static adapter with TypeScript, Tailwind, and shadcn-svelte`
  - Create `web/package.json`, `web/package-lock.json`, `web/tsconfig.json`, `web/vite.config.ts`, `web/svelte.config.js` (`adapter-static`, `fallback: 'index.html'`), `web/components.json`, `web/src/app.html`, `web/src/routes/+layout.ts` (`ssr = false`), `web/src/routes/+layout.svelte`, and `web/src/styles.css`.
- [x] `feat(api): serve static SvelteKit bundle with SPA fallback on non-/api routes`
  - Configure Axum to serve `web/build` on one origin with `index.html` fallback for non-`/api/*` GET requests while preserving JSON `404` on unknown `/api/*` paths.
- [x] `feat(web): add typed API client with CSRF header and session state handling`
  - Implement `web/src/lib/api.ts` handling same-origin session bootstrap (`/api/session`), `X-CSRF-Token` injection on mutations, and typed `401`/`403`/`409`/`422`/`429` error responses.
- [x] `feat(web): implement SOC case queue view with filters and handoff status badges`
  - Implement `web/src/routes/+page.svelte` with **My cases** / assignee / open-closed filters, cursor pagination, new-case modal, and **Awaiting acknowledgment** / **Acknowledged** / **Recipient changed** badges.
- [x] `feat(web): implement case detail view, assignee control, and finding linking`
  - Implement `web/src/routes/cases/[id]/+page.svelte` with assignee selector, close/reopen toggle, finding creation, link/detach actions, and case event timeline.
- [x] `feat(web): implement HandoffPanel with publish form, history, receipts, and 409 draft recovery`
  - Implement `web/src/lib/HandoffPanel.svelte` with citation selection (`1–20`), open questions (`0–20`), read-only current handoff, revision history pagination, recipient **Acknowledge** action, draft preservation with fresh `request_id` UUID on `409`, plain-text rendering (zero `{@html}`), and `https://`-only links.

---

## Phase 4 — AI Investigation Worker, Expanded SLM & CVE Enrichment

- [ ] `feat(slm): train and export expanded-schema distil SLM for full investigation drafts`
  - Extend Milestone 1 pipeline to train one expanded-schema distil SLM (`applicability`, `observations`, `hypotheses`, `unknowns`, `suggested_verification_actions` grounded in snippet IDs) and verify local `llama-server` (`-c 4096 -np 1`) output against the frozen schema.
- [x] `feat(db): add 0002_investigations.sql migration for runs, leases, and sources`
  - Create `api/migrations/0002_investigations.sql` with `investigation_runs` (`lease_token`, `lease_expires_at`, `enrichment`, `draft`, `review_recommendation`, `critique`, `stage_outcomes`, `failure_reason`, unique `(case_id, request_id)`) and `investigation_sources` (`https://` URL check).
- [x] `feat(investigations): implement investigation submission, queue caps, and status API`
  - Implement `api/src/investigations.rs`: `POST /api/cases/{id}/investigations` (`202` with replay idempotency and server-side query preview verification), `GET /api/cases/{id}/investigations/{run_id}`, team lock enforcing max 2 `running` + 10 `queued` (`429`), and PostgreSQL `LISTEN/NOTIFY`.
- [x] `feat(worker): implement lease-based investigation worker, stage budgets, and privacy filter`
  - Implement `api/src/bin/worker.rs` with `FOR UPDATE SKIP LOCKED` claiming, 75s lease + expiry reconciler (`failure_reason = 'lease_expired'`), 60s total budget (`Tavily 10s`, `SLM 20s`, `Decision 1 10s`, `Neon 20s`), and deterministic privacy redaction (RFC1918 IPs, internal hostnames, emails, credentials, private URLs).
- [x] `feat(providers): add Tavily advisory search and pinned CISA KEV catalog cache`
  - Implement `api/src/providers/tavily.rs` and `api/src/advisories.rs`: up to 3 concurrent `tokio::join!` queries (`max_results=5`, `include_answer=false`), allowlisted advisory domains + `https://` validation, bounded untrusted excerpts, and pinned 30-minute TTL CISA KEV JSON feed cache (`listed` / `not_listed_as_of_check` / `unverified`).
- [x] `feat(providers): add distil SLM client, Gemini Decision 1 router, and optional Neon critique`
  - Implement `api/src/providers/distil.rs` and `api/src/providers/gemini.rs` with strict JSON schema + citation ID validation, Decision 1 routing (`show_draft` / `request_deeper_review` / `insufficient_evidence`) plus deterministic escalation rules, and `ENABLE_NEON`-gated Gemini 4 Neon critique with graceful degradation to `needs_review`.
- [x] `feat(web): implement InvestigationPanel with query preview, stage progress, and side-by-side critique`
  - Implement `web/src/lib/InvestigationPanel.svelte` with visible public query approval dialog, live stage status polling, source/KEV/applicability view, side-by-side SLM draft & Neon critique, one-click copy into editable handoff draft, and manual handoff fallback on provider failure.

---

## Phase 5 — Evaluation, Automated Tests & Release Verification

- [x] `feat(eval): port Milestone 1 scorer and add 30 held-out product evaluation cases`
  - Create `eval/README.md`, `eval/cases.jsonl` (30 held-out synthetic cases across scenario families), and `eval/score.py` supporting the 5 ablation arms (evidence-only SLM, Tavily+SLM, Tavily+Neon, Tavily+SLM+Decision 1+selective Neon, rules-only router).
- [x] `test(api): add auth, tenant isolation, CSRF, and case management integration tests`
  - Create `api/tests/test_auth_cases.rs` covering OIDC session lifecycle, inactive member rejection, `reader` vs `analyst` permissions, cross-team `404` isolation, CSRF/Origin `403`, and case/finding mutations.
- [x] `test(api): add handoff concurrency, idempotency, and acknowledgment integration tests`
  - Create `api/tests/test_handoffs.rs` covering concurrent publish races, identical retry (`200`), conflicting `request_id` (`409`), reassignment/superseded receipt rules, and detached-finding masking.
- [x] `test(api): add investigation worker, privacy redaction, and provider failure tests`
  - Create `api/tests/test_investigations.rs` covering queue caps (`429`), privacy redaction, prompt-injection excerpts, invalid citation IDs, expired leases, timeouts, and unavailable Neon fallback.
- [x] `test(e2e): add Playwright two-analyst shift-handoff browser test suite`
  - Create `web/playwright.config.ts` and `web/tests/handoff.spec.ts` verifying Analyst A → Analyst B transfer, acknowledgment receipt, correction revision, reassignment, and deep-link reload.
- [x] `docs(deploy): add deployment runbook and verify compose, migrations, restart, and backup/restore`
  - Create `docs/deploy.md` documenting provider switches, `compose up`, SQLx migrations, restart persistence verification, and PostgreSQL backup/restore procedures.

---

## Phase 6 — Hybrid PostgreSQL + ClickHouse OSS

- [x] `docs: add Phase 6 Hybrid PostgreSQL + ClickHouse OSS roadmap to TODO.md`
  - Append Phase 6 commit-by-commit checklist to `TODO.md`.
- [x] `chore(infra): add ClickHouse OSS service, config, and init schema to Docker Compose`
  - Add ClickHouse 25.3-alpine, 4 GiB limits.xml, single-node MergeTree/ReplacingMergeTree initdb schema, Python config unit test, and env/deploy docs.
- [x] `feat(clickhouse): add typed ClickHouse HTTP client, config settings, and /readyz check`
  - Add `ClickHouseClient`, config settings/validation/redaction, startup `ensure_schema`, concurrent `/readyz` ping, and unit/mock-HTTP tests.
- [x] `feat(outbox): add 0003_clickhouse_outbox.sql migration and background batch relay`
  - Add transactional outbox migration, `FOR UPDATE SKIP LOCKED` visibility-timeout relay, enqueue hooks across cases/handoffs/seed/worker, and unit/mock-HTTP tests.
- [x] `feat(findings): add ClickHouse bulk finding ingest, filtered search, and on-demand case promotion`
  - Add `POST /api/findings/ingest` (`1..=1000`), filtered `GET /api/findings` with Postgres fallback, on-demand CH->PG promotion on case link, and integration tests.
- [x] `feat(analytics): add SOC KPI analytics endpoint powered by ClickHouse with Postgres fallback`
  - Add `GET /api/analytics/summary` computing team-scoped findings, handoff p50/p95 ack, and investigation/KEV metrics with Postgres fallback and tests.
- [x] `feat(web): add SOC KPI analytics strip and ClickHouse finding search/ingest controls`
  - Add KPI strip, bulk finding ingest modal, and ClickHouse finding search on case detail with Vitest + check + build verification.

---

## Phase 7 — Final Review, Test Coverage & README Polish

- [x] `fix(outbox): run ClickHouse relay in API and seed, isolate topic failures, and deduplicate case_events`
  - Spawn ClickHouse outbox relay loop in `nextsocops-api`, flush outbox after `seed`, perform best-effort immediate outbox flush after case/handoff mutations, isolate per-topic batch failures, and use `ReplacingMergeTree(created_at)` + `FINAL` for `case_events`.
- [x] `test(eval): add unit test suite for 5-arm product evaluation scorer`
  - Add `eval/test_score.py` covering prompt stripping, JSON/citation validation, conflict/escalation rules, percentiles, all 5 ablation arms, mock HTTP calls, and all 30 fixtures.
- [x] `test(web): extract telemetry validation helpers with unit tests and expand Playwright E2E coverage`
  - Extract pure telemetry/ingest/UTC helpers into `web/src/lib/telemetry-utils.ts` with Vitest coverage and expand `web/tests/handoff.spec.ts` to 5 accessible E2E flows.
- [x] `docs(readme): polish root README with plain-English overview, hybrid architecture, quick start, and test guide`
  - Rewrite root `README.md` with clear problem overview, hybrid architecture, zero-API-key Quick Start, local demo accounts, offline SLM setup, Milestone 1 benchmark summary, test commands, and repository layout.
- [x] `fix(web): untrack case refresh in route effect to preserve finding search and pass all 5 live E2E tests`
  - Untracked `refreshCase()` in `web/src/routes/cases/[id]/+page.svelte` so ClickHouse keyword/CVE finding searches persist cleanly, fixed E2E navigation/strict assertions in `web/tests/handoff.spec.ts`, and verified all offline suites + live PostgreSQL 16 (`79/79`), ClickHouse 25.3, Python (`24/24`), Eval (`30/30`), Vitest (`28/28`), and Playwright (`5/5`) tests pass with clean working tree.
