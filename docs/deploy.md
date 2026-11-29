# NextSOCOps Deployment & Operations Runbook

## 1. Hybrid Architecture & Feature Switches

NextSOCOps uses a **Hybrid PostgreSQL + ClickHouse OSS** architecture:

- **PostgreSQL 16 (system of record):** Owns team membership and sessions, cases, case-finding links, shift handoff revisions/acknowledgment receipts, investigation job leases, and the transactional outbox.
- **ClickHouse OSS 25.3 (analytics & high-volume telemetry):** Stores high-volume `findings`, `case_events`, `investigation_sources`, and `investigation_metrics` in single-node `MergeTree` / `ReplacingMergeTree` tables (memory capped to 4 GiB in `infra/clickhouse/config.d/limits.xml`).
- **Data flow:** With ClickHouse enabled, the API runs a relay that flushes PostgreSQL outbox records to ClickHouse. Team-scoped finding search and analytics use PostgreSQL when the flag is disabled.
- **Play UI & Readiness:** ClickHouse exposes its built-in HTTP Play UI at `http://localhost:8123/play` (loopback-only). `GET /readyz` concurrently checks PostgreSQL and ClickHouse (when `ENABLE_CLICKHOUSE=true`), returning `503` if either required dependency is unreachable.

Copy `.env.example` to `.env` and set server-side credentials (never expose provider keys to the browser):

| Variable | Example environment | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | `postgres://nextsocops:nextsocops@127.0.0.1:5432/nextsocops` | Primary PostgreSQL 16 database (system of record & transactional outbox) |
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

```bash
# 0. Create local environment file
test -f .env || cp .env.example .env

# 1. Start PostgreSQL 16, ClickHouse OSS 25.3, and local Keycloak OIDC realm (bound to 127.0.0.1)
docker compose up -d --wait

# 2. Build static SvelteKit console bundle (served by Axum on one origin)
(cd web && npm ci && npm run check && npm run build)

# 3. Apply SQLx migrations, provision the SOC team + 3 Keycloak accounts, and seed synthetic cases
#    (provision applies migrations before inserting team/members; nextsocops-api also verifies migrations on startup)
(cd api && cargo run --bin provision -- dev-keycloak && cargo run --bin seed)

# 4. Serve the API and built console on http://localhost:3000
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
curl -sf "http://127.0.0.1:8123/?query=SELECT%201"
```

## 3. Restart Persistence Verification

```bash
docker compose restart postgres clickhouse
# Confirm /readyz recovers to 200 and existing cases, handoff revisions, receipts, and ClickHouse rows persist
curl -sf http://localhost:3000/readyz
```

## 4. PostgreSQL & ClickHouse Backup & Restore

### PostgreSQL

```bash
# Backup
docker exec nextsocops-postgres pg_dump -U nextsocops -Fc nextsocops > nextsocops-backup.dump

# Restore into a fresh database
docker exec -i nextsocops-postgres pg_restore -U nextsocops -d nextsocops --clean --if-exists < nextsocops-backup.dump
```

### ClickHouse OSS

```bash
# Backup all NextSOCOps ClickHouse tables in Native binary format
for tbl in findings case_events investigation_sources investigation_metrics; do
  docker exec nextsocops-clickhouse clickhouse-client \
    --user nextsocops --password nextsocops \
    --query "SELECT * FROM nextsocops.${tbl} FORMAT Native" > "clickhouse-${tbl}.native"
done

# Restore into a freshly initialized ClickHouse instance (after 01_nextsocops.sql)
for tbl in findings case_events investigation_sources investigation_metrics; do
  docker exec -i nextsocops-clickhouse clickhouse-client \
    --user nextsocops --password nextsocops \
    --query "INSERT INTO nextsocops.${tbl} FORMAT Native" < "clickhouse-${tbl}.native"
done
```

## 5. Automated Verification Commands

```bash
# ClickHouse infrastructure & schema config unit tests
python3 -m unittest infra/clickhouse/test_infra_config.py

# Rust unit tests
(cd api && cargo test --locked --lib --bins)

# Integration tests reset tables. Set TEST_DATABASE_URL to a dedicated disposable database.
(cd api && TEST_DATABASE_URL="${TEST_DATABASE_URL:?Set a disposable database URL}" cargo test --locked -- --test-threads=1)

# Web unit tests, Svelte typecheck, and static build
(cd web && npm test && npm run check && npm run build)

# Held-out evaluation fixture check
python3 eval/score.py --validate-fixtures
```
