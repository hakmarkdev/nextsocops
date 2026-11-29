# NextSOCOps Deployment & Operations Runbook

## 1. Hybrid Architecture & Feature Switches

NextSOCOps uses a **Hybrid PostgreSQL + ClickHouse OSS** architecture:

- **PostgreSQL 19.0 (system of record):** Owns team membership and sessions, cases, case-finding links, shift handoff revisions/acknowledgment receipts, investigation job leases, and the transactional outbox.
- **ClickHouse OSS 26.11.5.8 (analytics & high-volume telemetry):** Stores high-volume `findings`, `case_events`, `investigation_sources`, and `investigation_metrics` in single-node `ReplacingMergeTree` tables (memory capped to 4 GiB in `infra/clickhouse/config.d/limits.xml`).
- **Data flow:** With ClickHouse enabled, the API runs a relay that flushes PostgreSQL outbox records to ClickHouse. Team-scoped finding search and analytics use PostgreSQL when the flag is disabled.
- **Play UI & Readiness:** ClickHouse exposes its built-in HTTP Play UI at `http://localhost:8123/play` (loopback-only). `GET /readyz` concurrently checks PostgreSQL and ClickHouse (when `ENABLE_CLICKHOUSE=true`), returning `503` if either required dependency is unreachable.

Copy `.env.example` to `.env` and set server-side credentials (never expose provider keys to the browser):

The table shows host-run values from `.env.example`. Compose overrides service addresses inside the backend and worker containers.

| Variable | Example environment | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | `postgres://nextsocops:nextsocops@127.0.0.1:5432/nextsocops` | Primary PostgreSQL 19.0 database (system of record & transactional outbox) |
| `ENABLE_CLICKHOUSE` | `true` | Enables ClickHouse OSS analytics, bulk findings, and `/readyz` readiness ping (`false` falls back to PostgreSQL) |
| `CLICKHOUSE_URL` | `http://127.0.0.1:8123` | ClickHouse HTTP interface URL (Play UI at `http://localhost:8123/play`) |
| `CLICKHOUSE_DB` | `nextsocops` | ClickHouse database name |
| `CLICKHOUSE_USER` | `nextsocops` | ClickHouse username |
| `CLICKHOUSE_PASSWORD` | `nextsocops` | ClickHouse password (never log or expose to browser) |
| `APP_ORIGIN` | `http://localhost:3000` | Allowed `Origin` header for CSRF protection |
| `SESSION_COOKIE_SECURE` | `false` (`true` in HTTPS prod) | Sets `Secure` attribute on session and OIDC flow cookies |
| `OIDC_ISSUER_URL` | `http://localhost:8081/realms/nextsocops` | OIDC IdP issuer URL |
| `ENABLE_INVESTIGATIONS` | `true` | Kill switch for new AI investigation submissions (manual cases/handoffs remain online) |
| `ENABLE_NEON` | `false` | Enables Gemini 4 Neon escalated critique (`false` routes escalated runs cleanly to `needs_review`) |
| `GEMINI_DECISION_MODEL` | `gemini-decision-1` | Model ID for Gemini Decision 1 triage routing (`x-goog-api-key` header) |
| `GEMINI_NEON_MODEL` | `gemini-4-neon` | Model ID for Gemini 4 Neon escalated critique (`x-goog-api-key` header) |
| `SLM_BASE_URL` | `http://127.0.0.1:8080/v1` | Local `llama-server` or hosted distil OpenAI-compatible endpoint |
| `WORKER_MAX_CONCURRENCY` | `8` | Bounded concurrent investigation jobs per worker process (clamped 2..64) |

## 2. Clean Startup & Provisioning

Run the following from the repository root using Docker Compose v2.24 or newer. The development manifest is `docker-compose.yaml`.

```bash
test -f .env || cp .env.example .env
docker compose up -d --wait
docker compose exec backend target/debug/seed
```

Open `http://localhost:3000`. Vite publishes this origin and proxies API and health requests over the Compose network. The backend provisions the three demo identities against the public Keycloak issuer and uses its internal discovery endpoint for server-side requests. The frontend and backend use Debian 13 Trixie images. Cargo artifacts and Linux Node modules live in Docker volumes. Edits to `web/src/` use Vite hot reload. Run `docker compose restart backend` after Rust edits, or `docker compose restart frontend` after changing the npm lockfile.

```bash
docker compose exec backend cargo test --locked --lib --bins
docker compose exec frontend npm run check
docker compose exec frontend npm test
docker compose exec frontend npm run build
docker compose --profile investigations up -d worker
```

The optional worker shares the API's compiled binaries. Restart it after rebuilding Rust. In Compose its model endpoint defaults to `http://host.docker.internal:8080/v1`; set `DOCKER_SLM_BASE_URL` to a model endpoint reachable from the container. On Linux a host model server bound only to loopback is accessible to a host-run worker.

**Upgrading existing data.** This version uses new `pgdata19` and `chdata26` volumes. Before replacing an older running stack, export any data you want to carry forward using the old servers. Use a PostgreSQL logical dump and restore it into a fresh PostgreSQL 19 database. Restore the ClickHouse Native exports into the initialized new tables. The original volumes remain available when you stop the old stack with `docker compose down`. For a migration, first start only the three infrastructure services, restore using the commands below, then start the backend and frontend. Seed only if you want demo cases. [Backup and restore](#4-postgresql--clickhouse-backup--restore)

### Run the application on the host

For a static build served by Axum, run the API on the host. If you are switching from the Compose application, stop its frontend, backend and worker first to release port 3000 and avoid competing workers.

```bash
test -f .env || cp .env.example .env
docker compose up -d --wait postgres clickhouse keycloak
(cd web && npm ci && npm run build)
(cd api && cargo run --bin provision -- dev-keycloak && cargo run --bin seed)
(cd api && cargo run --bin nextsocops-api)
```

For connected investigations, first obtain the GGUF using the [model acquisition guide](../distillabs-slm-nextsocops-m1/README.md#obtain-the-model). Set `MODEL_GGUF` to its absolute filename. Start the model server and the worker in separate terminals from the repository root. Add provider keys to the server environment for the connected stages.

```bash
llama-server -m "${MODEL_GGUF:?Set MODEL_GGUF to the GGUF path}" --jinja -c 4096 -np 1 \
  --host 127.0.0.1 --port 8080 --chat-template-kwargs '{"enable_thinking": false}'
```

```bash
(cd api && cargo run --bin worker)
```

Verify health endpoints and ClickHouse Play UI:

```bash
curl -sf http://localhost:3000/healthz
curl -sf http://localhost:3000/readyz
# Optional: verify ClickHouse HTTP ping directly or open http://localhost:8123/play
curl -sf http://127.0.0.1:8123/ping
```

## 3. Restart Persistence Verification

```bash
docker compose restart postgres clickhouse
# Confirm /readyz recovers to 200 and existing cases, handoff revisions, receipts, and ClickHouse rows persist
curl --fail --retry 30 --retry-connrefused --retry-delay 1 http://localhost:3000/readyz
```

## 4. PostgreSQL & ClickHouse Backup & Restore

### PostgreSQL

```bash
# Backup
docker compose exec -T postgres pg_dump -U nextsocops -Fc nextsocops > nextsocops-backup.dump

# Restore into a fresh database
docker compose exec -T postgres pg_restore -U nextsocops -d nextsocops --clean --if-exists < nextsocops-backup.dump
```

### ClickHouse OSS

```bash
# Backup all NextSOCOps ClickHouse tables in Native binary format
for tbl in findings case_events investigation_sources investigation_metrics; do
  docker compose exec -T clickhouse clickhouse-client \
    --user nextsocops --password nextsocops \
    --query "SELECT * FROM nextsocops.${tbl} FORMAT Native" > "clickhouse-${tbl}.native"
done

# Restore into a freshly initialized ClickHouse instance (after 01_nextsocops.sql)
for tbl in findings case_events investigation_sources investigation_metrics; do
  docker compose exec -T clickhouse clickhouse-client \
    --user nextsocops --password nextsocops \
    --query "INSERT INTO nextsocops.${tbl} FORMAT Native" < "clickhouse-${tbl}.native"
done
```

## 5. Automated Verification Commands

```bash
# Evaluation scorer and ClickHouse configuration tests
python3 -m unittest discover -s eval
python3 -m unittest discover -s infra/clickhouse

# Rust formatting, lint checks, and unit tests
(cd api && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked --lib --bins)

# Integration tests reset tables. Set TEST_DATABASE_URL to a dedicated disposable database.
(cd api && TEST_DATABASE_URL="${TEST_DATABASE_URL:?Set a disposable database URL}" cargo test --locked -- --test-threads=1)

# Web unit tests, Svelte typecheck, and static build
(cd web && npm test && npm run check && npm run build)

# Held-out evaluation fixture check
python3 eval/score.py --validate-fixtures
```
