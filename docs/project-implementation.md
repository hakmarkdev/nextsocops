# NextSOCOps implementation

## Runtime and data ownership

| Component | Responsibility | Entry point |
| --- | --- | --- |
| SvelteKit console | Case queue, findings, revision editor, receipts and investigation review | [Routes](../web/src/routes) |
| Axum API | Runs SQLx migrations, authenticates sessions and handles case mutations. In host mode it also serves the static console. | [API startup](../api/src/main.rs) |
| Keycloak and PostgreSQL 19.0 | Keycloak authenticates the user with OIDC and PKCE. PostgreSQL stores team membership, sessions, cases, finding links, handoffs, receipts, jobs and the transactional outbox. | [Realm](../infra/keycloak/nextsocops-realm.json) · [Migrations](../api/migrations) |
| ClickHouse OSS 26.11.5.8 | Stores findings, case events, investigation sources and metrics for team-scoped queries. The API starts the outbox relay when ClickHouse is enabled. | [Relay](../api/src/storage/outbox.rs) · [Analytics](../api/src/routes/analytics.rs) |
| Investigation worker | Claims PostgreSQL jobs, gathers evidence, invokes the configured models and persists stage outcomes | [Worker engine](../api/src/worker/mod.rs) · [Executor](../api/src/worker/executor.rs) |

Compose runs the infrastructure, Rust backend and Vite development frontend. Vite proxies same-origin requests to the API. The optional investigations profile starts the worker. In host mode Axum serves the static bundle. The example environment enables ClickHouse. With it disabled, queries use PostgreSQL. Readiness includes a ClickHouse ping when enabled. [Runbook](project-deploy.md)

The Rust API (`api/src/`) is organized into focused submodules: [`auth/`](../api/src/auth) (OIDC PKCE flow, signed/hashed session cookies, CSRF and role extractors), [`domain/`](../api/src/domain) (enums, validation, keyset cursors), [`storage/`](../api/src/storage) (PostgreSQL pool/migrations, ClickHouse HTTP client, outbox relay), [`routes/`](../api/src/routes) (HTTP handlers), [`providers/`](../api/src/providers) (privacy redaction, CISA KEV, Tavily, Distil SLM, Gemini), [`worker/`](../api/src/worker) (enrichment bundle and leased executor), plus shared [`error.rs`](../api/src/error.rs), [`extractors.rs`](../api/src/extractors.rs), and [`shutdown.rs`](../api/src/shutdown.rs).

## Workflow contracts

- **Case and finding management.** The API checks team scope and role on operations. Bulk ingestion accepts up to 1,000 findings. Search filters the team’s finding store. Linking a ClickHouse finding to a case promotes it into the transactional workflow. The outbox groups pending writes by destination and retries failed deliveries. [Cases](../api/src/routes/cases.rs) · [Findings](../api/src/routes/findings.rs)
- **Publishing and acknowledgment.** A publication names an expected revision and a request ID. An identical retry returns the existing revision. A stale editor receives a conflict, refreshes the revision and retains the draft for resubmission. Only the addressed current assignee can create a receipt for the latest revision on an open case. A retry by the original recipient returns their existing receipt. Readback masks detached finding details. [Handoffs](../api/src/routes/handoffs.rs)
- **Investigation submission.** The analyst selects case findings and previews the public lookup terms. The server verifies the preview, applies queue limits and records the job. The worker claims work with a lease and checks ownership when persisting results. A 60-second total budget bounds the provider stages, and a reconciler handles expired leases. [Investigations](../api/src/routes/investigations.rs)
- **Evidence and review.** The worker sanitizes local context, queries Tavily for public advisories and checks a cached CISA KEV catalog. It validates structured SLM output and citation IDs. Decision 1 and deterministic rules route the draft. Neon critique is optional. Missing information or a failed provider leaves the analyst a manual review path. [Providers](../api/src/providers)

## Configuration, verification and limits

The example environment configures the database endpoints, OIDC issuer, origin, provider keys and worker concurrency. Keep provider credentials server-side. The investigation flag controls new submissions and the Neon flag controls deeper critique. [Environment template](../.env.example)

CI runs Rust unit tests, frontend checks and Vitest, plus Python scorer and infrastructure tests. A separate Chromium suite runs against a provisioned API, Keycloak, PostgreSQL and ClickHouse. Database-backed Rust integration tests require a disposable database. [Test commands](project-deploy.md#5-automated-verification-commands) · [Browser workflow](../.github/workflows/e2e-tests.yml)

The submitted model was trained and scored on three output fields. The runtime validator can also accept richer observations and suggested verification actions. Training and benchmarking a dedicated expanded-schema model remains open. Live Tavily and Gemini stages require connectivity and credentials. The product harness uses saved advisory text for its five ablation arms. Human review is still needed to establish whether the resulting claims are supported. [Model results](../distillabs-slm-nextsocops-m1/results.md) · [Product evaluation](../eval/README.md)
