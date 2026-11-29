# NextSOCOps

**Conflict-safe SOC shift handoffs, hybrid PostgreSQL + ClickHouse case telemetry, and privacy-bounded offline SLM + connected AI CVE triage.**

- **Design specification:** [docs/final-impl.md](docs/final-impl.md)
- **Product overview:** [docs/final hackathon-idea.md](docs/final%20hackathon-idea.md)
- **Deployment runbook:** [docs/deploy.md](docs/deploy.md)
- **Eval harness:** [eval/README.md](eval/README.md)
- **Roadmap:** [TODO.md](TODO.md)

---

## What NextSOCOps Is

Security operations teams lose critical context in three places:

1. **Alert fatigue** across noisy SIEM findings that are expensive to store and slow to search in a transactional database.
2. **Fragile shift handoffs** where analysts overwrite each other's notes, lose track of which version a teammate actually read, or leak stale evidence after findings change.
3. **Ungrounded CVE triage** where LLM summaries hallucinate citations, conflate public advisories with unverified local software versions, or leak internal IPs and credentials to external AI APIs.

**NextSOCOps** solves all three in a single-origin SOC console built with **Rust (Axum + SQLx)**, **SvelteKit (TypeScript + Tailwind CSS)**, **PostgreSQL 16**, **ClickHouse OSS 25.3**, **Keycloak OIDC**, and an offline **`Qwen3.5-4B` SLM** served via `llama.cpp`.

---

## Key Capabilities

### 1. Conflict-Safe Shift Handoffs
- **Optimistic Concurrency & Draft Recovery:** Publishing a handoff requires `expected_revision` (`0` for the first revision) and a client `request_id` UUID. Identical author retries return `200`, while concurrent edits return `409 Conflict` with canonical JSON digest checking and client-side draft preservation (`request_id` rotation) so analyst work is never lost.
- **Detached-Citation Masking:** If a cited finding is later detached from a case, the API masks the finding's `source_label`, `summary`, and `source_reference` without leaking details while keeping the author's original observation text intact.
- **Single-Owner Acknowledgment Receipts:** Only the addressed, active `current_assignee` on an open case can acknowledge the latest revision. PostgreSQL trigger `trg_handoff_revisions_immutable` enforces publication and receipt immutability once written.

### 2. Hybrid PostgreSQL 16 + ClickHouse OSS 25.3 Architecture
- **PostgreSQL 16 (ACID Control Plane):** Owns teams, OIDC members/sessions, cases, case-finding links, immutable handoff revisions/receipts, investigation job leases, `case_events`, and the `clickhouse_outbox` table.
- **ClickHouse OSS 25.3 (Telemetry & Analytics):** Stores high-volume `findings`, `case_events`, `investigation_sources`, and `investigation_metrics` in single-node `MergeTree` / `ReplacingMergeTree` tables (4 GiB memory cap in `infra/clickhouse/config.d/limits.xml`). Powers bulk SIEM ingest (`POST /api/findings/ingest`, up to 1,000 findings per batch), token/bloom-filtered search (`GET /api/findings`), on-demand promotion of findings into PostgreSQL when linked to a case, and team-scoped SOC KPI analytics (`GET /api/analytics/summary`).
- **Transactional Outbox & Automatic Fallback:** PostgreSQL writes enqueue replication rows into `clickhouse_outbox` inside the same transaction, flushed asynchronously by the outbox relay. Setting `ENABLE_CLICKHOUSE=false` transparently routes finding ingest, search, and KPI analytics back to PostgreSQL.

### 3. Privacy-Bounded Offline SLM + Connected Review
- **Deterministic Privacy Filter:** Before any text leaves the host for external lookup, `sanitize_finding_summary` redacts private/RFC1918/loopback/link-local (`169.254.0.0/16`) / CGNAT (`100.64.0.0/10`) IPv4 addresses, private IPv6 addresses, internal hostnames (`.local`, `.internal`, `.corp`, `.lan`, `.intranet`, `.priv`, `.home.arpa`), private/userinfo URLs, emails, Active Directory `DOMAIN\user` accounts, UNC paths, PEM blocks, and API/auth secrets.
- **Grounded Public Enrichment:** Analysts preview and approve exact public search terms (`cve_id` or controlled topic + product) before the worker runs up to 3 allowlisted **Tavily** queries and checks a pinned 30-minute TTL **CISA KEV** catalog cache (`listed`, `not_listed_as_of_check`, or `unverified`).
- **Offline SLM + Optional Gemini Escalation:** A local **`Qwen3.5-4B`** model via `llama.cpp` extracts structured applicability JSON grounded strictly in input `[F#]` / `[V#]` snippet IDs. Optional **Gemini Decision 1** (`gemini-decision-1`) + deterministic conflict rules route drafts to `show_draft`, `insufficient_evidence`, or `request_deeper_review`, with **`ENABLE_NEON`** gating optional **Gemini 4 Neon** (`gemini-4-neon`) deeper critique (falling back cleanly to `needs_review` when disabled or unavailable).

---

## Architecture & Data Flow

```text
Browser (SvelteKit static SPA, same origin)
   │
   ▼
NextSOCOps API (Rust / Axum, 127.0.0.1:3000) ◄──► Keycloak OIDC PKCE (127.0.0.1:8081)
   │
   ├──► PostgreSQL 16 (127.0.0.1:5432)
   │      ├── Control plane (cases, handoff_revisions, sessions, leases, case_events)
   │      └── Transactional clickhouse_outbox ──► ClickHouse OSS 25.3 (127.0.0.1:8123 / 9000)
   │                                              (bulk findings, search, KPI analytics)
   └──► Investigation Worker (`worker` binary, LISTEN/NOTIFY + FOR UPDATE SKIP LOCKED)
          ├── Deterministic privacy redaction
          ├── Tavily advisory search + CISA KEV JSON cache
          ├── Local llama-server (`Qwen3.5-4B` Q4_K_M, 127.0.0.1:8080/v1)
          └── Optional Gemini Decision 1 + Gemini 4 Neon (when `ENABLE_NEON=true`)
```

| Service | Host Port / URL | Purpose |
| --- | --- | --- |
| **NextSOCOps API + Web** | `http://localhost:3000` (`127.0.0.1:3000`) | Axum REST API, OIDC PKCE auth/sessions, and static SvelteKit console |
| **PostgreSQL 16** | `127.0.0.1:5432` | ACID system of record, immutable handoffs, job leases, `clickhouse_outbox` |
| **ClickHouse OSS 25.3** | `127.0.0.1:8123` (HTTP / Play UI), `127.0.0.1:9000` (TCP) | Bulk SIEM finding lake, filtered search, SOC KPI analytics (`http://localhost:8123/play`) |
| **Keycloak 26.0** | `http://localhost:8081` (`127.0.0.1:8081`) | Local OIDC provider with pre-imported `nextsocops` realm |
| **`llama-server` (Optional)** | `http://127.0.0.1:8080/v1` | OpenAI-compatible local `llama.cpp` server for offline SLM extraction |

---

## Quick Start

### Mode A — Full Console Locally (No API Keys or GPU Required)

Run the full web console, OIDC login, conflict-safe handoffs, ClickHouse finding lake, and KPI analytics locally with zero external API keys or GPU:

```bash
# 1. Copy the default environment configuration
cp .env.example .env

# 2. Start PostgreSQL 16, ClickHouse OSS 25.3, and Keycloak OIDC (all bound to 127.0.0.1)
docker compose up -d --wait

# 3. Install frontend dependencies and build the static SvelteKit bundle
cd web && npm install && npm run build && cd ..

# 4. Run migrations, provision the SOC team + demo accounts, seed cases, and start the API + Web server
cd api && cargo run --bin provision -- dev-keycloak && cargo run --bin seed && cargo run --bin nextsocops-api
```

Open **`http://localhost:3000`** in your browser (health endpoints: `GET /healthz` and `GET /readyz`; ClickHouse Play UI: `http://localhost:8123/play`).

#### Local Demo Accounts (`infra/keycloak/nextsocops-realm.json`)

| Username | Password | Role | Display Name | Email |
| --- | --- | --- | --- | --- |
| `analyst-a` | `analyst-a-pass` | `analyst` | Alice Chen (Analyst A) | `analyst-a@nextsocops.local` |
| `analyst-b` | `analyst-b-pass` | `analyst` | Bob Patel (Analyst B) | `analyst-b@nextsocops.local` |
| `reader-1` | `reader-1-pass` | `reader` | Carol Diaz (Reader) | `reader-1@nextsocops.local` |

> **Tip:** Open two browser windows (or one normal + one incognito window) signed in as `analyst-a` and `analyst-b` to test live shift handoffs, acknowledgments, and `409` draft recovery end to end. Sign in as `reader-1` to verify read-only access controls.

---

### Mode B — Add Offline Local SLM (`llama.cpp`) & Connected AI Worker

To run AI-assisted CVE investigations alongside the console:

1. **Start the local offline SLM (`llama.cpp`)** on `127.0.0.1:8080`:
   ```bash
   # On 16 GB Apple Silicon, keep -c 4096 -np 1 -ngl 99 to fit KV cache in unified memory without swap
   llama-server -m hackathon-mds/distil-hackathon/nextsocops-m1/nextsocops-4b-it2.gguf \
     --jinja -c 4096 -np 1 -ngl 99 --host 127.0.0.1 --port 8080 \
     --chat-template-kwargs '{"enable_thinking": false}'
   ```

2. **Configure `.env` feature flags and provider keys** (all keys remain server-side):
   - `ENABLE_CLICKHOUSE=true` — Enables ClickHouse OSS ingest/search/KPI analytics (`false` falls back to PostgreSQL).
   - `ENABLE_INVESTIGATIONS=true` — Enables AI investigation submission (`false` pauses new runs while keeping cases/handoffs online).
   - `ENABLE_NEON=false` — Set `true` to enable **Gemini 4 Neon** (`GEMINI_NEON_MODEL=gemini-4-neon`) escalated critique; when `false`, escalated runs transition cleanly to `needs_review`.
   - `TAVILY_API_KEY=` — Optional Tavily API key for live public advisory search.
   - `GCP_GEMINI_API_KEY=` — Optional Gemini API key (sent via `x-goog-api-key` header) for `GEMINI_DECISION_MODEL=gemini-decision-1` and `GEMINI_NEON_MODEL=gemini-4-neon`.

3. **Start the investigation worker** in a separate terminal:
   ```bash
   cd api && cargo run --bin worker
   ```

---

## Milestone 1 Offline Model Summary

The Milestone 1 offline CVE applicability extractors were distilled on the **distil labs** platform from `zai.glm-5.3-low-thinking` and quantized to `Q4_K_M` with `llama.cpp` (`b12774`):

| Model | Artifact / Size (`Q4_K_M`) | `llm-as-a-judge` | Held-Out JSON Validity / IDs | Apple M5 Latency (`p50` / `p95`) |
| --- | --- | --- | --- | --- |
| **Teacher (`zai.glm-5.3-low-thinking`)** | Cloud API | `0.8906` | — | Network-bound |
| **Tuned `Qwen3.5-4B` (`2865a627`)** | `2.6 GB` (`nextsocops-4b-it2.gguf`) | **`0.9014`** | `208/208` valid, `0` invented IDs (`91.3%` applicability) | `1,605 ms` / `2,341 ms` |
| **Tuned `Qwen3.5-2B` (`86ea4a59`)** | `1.2 GB` (`nextsocops-2b-it1.gguf`) | `0.8606` | `208/208` valid, `0` invented IDs (`86.1%` applicability) | `489 ms` / `789 ms` |

- **Product Evaluation Harness (`eval/`):** Validates **30/30** held-out synthetic cases (`eval/cases.jsonl`) across 6 scenario families (`affected`, `unaffected_fixed`, `unaffected_distro_backport`, `unknown_missing_version_kev`, `unknown_missing_config`, `unknown_conflicting_or_unrelated`) with strict JSON schema checks and **0 invented evidence IDs**, plus 5 ablation arms in [eval/score.py](eval/score.py).

---

## Testing & Verification Suite

### Fast Offline / Mock Suites (No Live Database Required)

| Suite | Command | What It Verifies |
| --- | --- | --- |
| **Rust Unit & Mock-HTTP Tests** | `cd api && cargo test --offline` | Config redaction/validation, OIDC/CSRF guards, privacy filter, outbox batching, ClickHouse mock HTTP |
| **Web Unit Tests (Vitest)** | `cd web && npm test` | Handoff draft/citation utilities and telemetry/ingest validation helpers |
| **Web Typecheck** | `cd web && npm run check` | `svelte-kit sync` + `svelte-check` TypeScript and Svelte diagnostics |
| **ClickHouse Infra Config Tests** | `python3 -m unittest infra/clickhouse/test_infra_config.py` | ClickHouse 4 GiB limits XML and single-node schema DDL invariants |
| **Eval Scorer Unit Tests** | `python3 -m unittest eval/test_score.py` | Prompt stripping, schema validation, conflict rules, ablation arms, mock endpoints |
| **Eval Fixture Validation** | `python3 eval/score.py --validate-fixtures` | Structural validity of all 30 held-out cases in `eval/cases.jsonl` |
| **Compose Config Check** | `docker compose config --quiet` | `compose.yaml` schema and variable interpolation validity |

### Full Live-Stack Suites (Requires Running Compose Stack + API)

| Suite | Command | What It Verifies |
| --- | --- | --- |
| **DB-Backed Rust Integration Tests** | `cd api && TEST_DATABASE_URL=postgres://nextsocops:nextsocops@127.0.0.1:5432/nextsocops_test cargo test --offline -- --test-threads=1` | Full PostgreSQL + ClickHouse hybrid endpoints, handoff concurrency, worker leases (use a dedicated `nextsocops_test` DB since tests reset tables) |
| **Playwright E2E Browser Suite** | `cd web && npx playwright test` | Two-analyst shift handoff, `409` conflict recovery, reader permissions, bulk ingest & investigation preview |

---

## Repository Structure

```text
NextSoCOps/
├── api/                 # Rust Axum REST API, SQLx migrations (0001-0003), worker, provision & seed CLIs, tests
├── web/                 # SvelteKit static console (TypeScript, Tailwind CSS), Vitest unit tests, Playwright E2E
├── infra/               # Docker Compose Keycloak realm (`nextsocops-realm.json`) & ClickHouse config/initdb
├── eval/                # 30 held-out CVE evaluation cases (`cases.jsonl`), 5-arm scorer (`score.py`), unit tests
├── docs/
│   ├── deploy.md        # Production/local startup, restart persistence, and PostgreSQL/ClickHouse backup & restore
│   ├── final-impl.md    # Technical architecture, API/DB contracts, and Milestone 1 verification log
│   └── final hackathon-idea.md  # Product PoC scope and analyst user journeys
├── compose.yaml         # PostgreSQL 16, ClickHouse OSS 25.3, and Keycloak 26.0 services (127.0.0.1-bound)
├── .env.example         # Documented environment variables and feature switches
└── TODO.md              # Commit-by-commit implementation checklist
```
