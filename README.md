# NextSOCOps

Standalone single-team SOC case, shift-handoff, and AI-assisted CVE investigation console.

- **Design specification:** [docs/final-impl.md](docs/final-impl.md)
- **Product overview:** [docs/final hackathon-idea.md](docs/final%20hackathon-idea.md)
- **Deployment runbook:** [docs/deploy.md](docs/deploy.md)
- **Commit-by-commit roadmap:** [TODO.md](TODO.md)

## Architecture

```text
Browser (SvelteKit static) → NextSOCOps API (Rust / Axum) → PostgreSQL 16 (system of record + outbox)
                                    ↕                              ↕
                            OIDC (Keycloak)              ClickHouse OSS 25.3 (findings, events, KPIs)
                                                                   ↕
                                                         Investigation Worker
                                                           → Tavily Search
                                                           → CISA KEV JSON cache
                                                           → distil labs SLM (llama-server / API)
                                                           → Gemini Decision 1
                                                           → Gemini 4 Neon (ENABLE_NEON=true)
```

- **Hybrid PostgreSQL + ClickHouse OSS:** PostgreSQL 16 owns transactional state (auth, cases, handoff revisions/receipts, outbox), while ClickHouse OSS (`http://localhost:8123/play` Play UI) stores high-volume findings, case event logs, investigation sources/metrics, and SOC KPI analytics.

## Quick Start (Local Development)

1. Copy `.env.example` to `.env` and optionally fill in provider keys (`TAVILY_API_KEY`, `GCP_GEMINI_API_KEY`).
2. Start local infrastructure (PostgreSQL 16, ClickHouse OSS 25.3, and Keycloak OIDC realm, bound to `127.0.0.1`):
   ```bash
   docker compose up -d --wait
   ```
   Verify `/readyz` (`http://localhost:3000/readyz`) once the API is running, or open the ClickHouse Play UI at `http://localhost:8123/play`.
3. Build the static SvelteKit console bundle (served by Axum on the same origin):
   ```bash
   (cd web && npm ci && npm run check && npm run build)
   ```
4. Apply SQLx migrations, provision the SOC team + 3 local Keycloak accounts, and seed synthetic cases:
   ```bash
   (cd api && cargo run --bin provision -- dev-keycloak && cargo run --bin seed)
   ```
5. Start local offline SLM inference (on 16 GB Apple Silicon, always pass `-c 4096 -np 1` to `llama-server` to prevent KV-cache swap):
   ```bash
   llama-server -m hackathon-mds/distil-hackathon/nextsocops-m1/nextsocops-4b-it2.gguf \
     --jinja -c 4096 -np 1 --host 127.0.0.1 --port 8080 \
     --chat-template-kwargs '{"enable_thinking": false}'
   ```
6. Start the REST API + SPA server and the investigation worker (in separate terminals):
   ```bash
   (cd api && cargo run --bin nextsocops-api)
   (cd api && cargo run --bin worker)
   ```

## Milestone 1 (Offline Evidence Extractor)

The Milestone 1 offline `Qwen3.5-4B` (`0.9014` vs `0.8906` teacher, `2.6 GB` `Q4_K_M`, M5 `p50 = 1,605 ms`) and `Qwen3.5-2B` (`1.2 GB`, `p50 = 489 ms`) models and run logs live in `hackathon-mds/distil-hackathon/nextsocops-m1/`.
