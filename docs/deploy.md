# NextSOCOps Deployment & Operations Runbook

## 1. Environment & Provider Feature Switches

Copy `.env.example` to `.env` and set server-side credentials (never expose provider keys to the browser):

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | `postgres://nextsocops:nextsocops@127.0.0.1:5432/nextsocops` | Primary PostgreSQL 16 database |
| `APP_ORIGIN` | `http://localhost:3000` | Allowed `Origin` header for CSRF protection |
| `SESSION_COOKIE_SECURE` | `false` (`true` in HTTPS prod) | Sets `Secure` attribute on session and OIDC flow cookies |
| `OIDC_ISSUER_URL` | `http://localhost:8081/realms/nextsocops` | OIDC IdP issuer URL |
| `ENABLE_INVESTIGATIONS` | `true` | Kill switch for new AI investigation submissions (manual cases/handoffs remain online) |
| `ENABLE_NEON` | `false` | Enables Gemini 4 Neon escalated critique (`false` routes escalated runs cleanly to `needs_review`) |
| `SLM_BASE_URL` | `http://127.0.0.1:8080/v1` | Local `llama-server` or hosted distil OpenAI-compatible endpoint |

## 2. Clean Startup & Provisioning

```bash
# 1. Start PostgreSQL 16 and local Keycloak OIDC realm
docker compose up -d

# 2. Build static SvelteKit console bundle (served by Axum on one origin)
(cd web && npm ci && npm run check && npm run build)

# 3. Apply migrations, provision the SOC team + 3 Keycloak accounts, and seed synthetic cases
(cd api && cargo run --bin provision -- dev-keycloak && cargo run --bin seed)

# 4. Start the local offline SLM (on 16 GB Apple Silicon, always pass -c 4096 -np 1)
llama-server -m hackathon-mds/distil-hackathon/nextsocops-m1/nextsocops-4b-it2.gguf \
  --jinja -c 4096 -np 1 --host 127.0.0.1 --port 8080 \
  --chat-template-kwargs '{"enable_thinking": false}'

# 5. Start the REST API + SPA server and the investigation worker
(cd api && cargo run --bin nextsocops-api)
(cd api && cargo run --bin worker)
```

Verify health endpoints:

```bash
curl -sf http://localhost:3000/healthz
curl -sf http://localhost:3000/readyz
```

## 3. Restart Persistence Verification

```bash
docker compose restart postgres
# Confirm /readyz recovers to 200 and existing cases, handoff revisions, and receipts persist
curl -sf http://localhost:3000/readyz
```

## 4. PostgreSQL Backup & Restore

```bash
# Backup
docker exec nextsocops-postgres pg_dump -U nextsocops -Fc nextsocops > nextsocops-backup.dump

# Restore into a fresh database
docker exec -i nextsocops-postgres pg_restore -U nextsocops -d nextsocops --clean --if-exists < nextsocops-backup.dump
```

## 5. Automated Verification Commands

```bash
# Rust unit + integration tests (set DATABASE_URL to exercise DB-backed suites)
(cd api && cargo test)

# Web unit tests, Svelte typecheck, and static build
(cd web && npm test && npm run check && npm run build)

# Held-out evaluation fixture check
python3 eval/score.py --validate-fixtures
```
