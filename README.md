# NextSOCOps

A single-team SOC case console for evidence-backed shift handoffs and CVE triage. Try the two-analyst handoff locally, or run the offline model against a saved evidence bundle.

- [Project scope and demo journeys](docs/project-scope.md)
- [Architecture and implementation](docs/project-implementation.md)
- [Deployment and configuration](docs/deploy.md)
- [Offline model, acquisition and reproduction](distillabs-slm-nextsocops-m1/README.md)
- [Product evaluation harness](eval/README.md)

## Try the console

With Docker Compose, Rust and Node.js installed, start the local services and build the console. Case management, handoffs and telemetry run without external provider credentials.

```bash
# 1. Copy the default environment configuration
test -f .env || cp .env.example .env

# 2. Start PostgreSQL 16, ClickHouse OSS 25.3, and Keycloak OIDC (all bound to 127.0.0.1)
docker compose up -d --wait

# 3. Install frontend dependencies and build the static SvelteKit bundle
cd web && npm ci && npm run build && cd ..

# 4. Run migrations, provision the SOC team + demo accounts, seed cases, and start the API + Web server
cd api && cargo run --bin provision -- dev-keycloak && cargo run --bin seed && cargo run --bin nextsocops-api
```

Open **`http://localhost:3000`** in your browser (health endpoints: `GET /healthz` and `GET /readyz`; ClickHouse Play UI: `http://localhost:8123/play`).

### Local demo accounts

| Username | Password | Role | Display Name | Email |
| --- | --- | --- | --- | --- |
| `analyst-a` | `analyst-a-pass` | `analyst` | Alice Chen (Analyst A) | `analyst-a@nextsocops.local` |
| `analyst-b` | `analyst-b-pass` | `analyst` | Bob Patel (Analyst B) | `analyst-b@nextsocops.local` |
| `reader-1` | `reader-1-pass` | `reader` | Carol Diaz (Reader) | `reader-1@nextsocops.local` |

> **Tip:** Open two browser windows (or one normal + one incognito window) signed in as `analyst-a` and `analyst-b` to test live shift handoffs, acknowledgments, and `409` draft recovery end to end. Sign in as `reader-1` to verify read-only access controls.

## Try the offline extractor

The model guide includes the winning adapter ID, export commands, GGUF checksum and a portable runner for the 208-case benchmark. The quantized 4B model correctly classified 190 of 208 frozen synthetic cases in the milestone run. The separate 30-case product harness exercises routing with saved advisory text. [Model proof](distillabs-slm-nextsocops-m1/README.md) · [Recorded results](distillabs-slm-nextsocops-m1/results.md)

## GitHub Pages

Preview the project guide with `python3 -m http.server --directory pages 8000` and open `http://localhost:8000`. For publication, select **Settings → Pages → Source → GitHub Actions**. Changes to the site on `main` trigger the Pages workflow. [Static site source](pages/index.html)

## Testing & Verification Suite

On pushes and pull requests, the [unit workflow](.github/workflows/unit-tests.yml) checks Svelte and TypeScript and runs Vitest alongside the Rust and Python suites. A separate [end-to-end workflow](.github/workflows/end-to-end.yml) builds the console and API, starts PostgreSQL, ClickHouse and Keycloak, provisions demo accounts and runs Playwright in Chromium. These browser scenarios use no external AI credentials.

### Fast Offline / Mock Suites (No Live Database Required)

| Suite | Command | What It Verifies |
| --- | --- | --- |
| **Rust Unit & Mock-HTTP Tests** | `cd api && cargo test --locked --lib --bins` | Config redaction/validation, OIDC/CSRF guards, privacy filter, outbox batching, ClickHouse mock HTTP |
| **Web Unit Tests (Vitest)** | `cd web && npm test` | Handoff draft/citation utilities and telemetry/ingest validation helpers |
| **Web Typecheck** | `cd web && npm run check` | `svelte-kit sync` + `svelte-check` TypeScript and Svelte diagnostics |
| **ClickHouse Infra Config Tests** | `python3 -m unittest infra/clickhouse/test_infra_config.py` | ClickHouse 4 GiB limits XML and single-node schema DDL invariants |
| **Eval Scorer Unit Tests** | `python3 -m unittest eval/test_score.py` | Prompt stripping, schema validation, conflict rules, ablation arms, mock endpoints |
| **Eval Fixture Validation** | `python3 eval/score.py --validate-fixtures` | Structural validity of all 30 held-out cases in `eval/cases.jsonl` |
| **Compose Config Check** | `docker compose config --quiet` | `compose.yaml` schema and variable interpolation validity |

### Full Live-Stack Suites (Requires Running Compose Stack + API)

| Suite | Command | What It Verifies |
| --- | --- | --- |
| **DB-Backed Rust Integration Tests** | `cd api && TEST_DATABASE_URL=postgres://nextsocops:nextsocops@127.0.0.1:5432/nextsocops_test cargo test --locked -- --test-threads=1` | Full PostgreSQL + ClickHouse hybrid endpoints, handoff concurrency, worker leases (use a dedicated `nextsocops_test` DB since tests reset tables) |
| **Playwright E2E Browser Suite** | `cd web && npx playwright test` | Two-analyst shift handoff, `409` conflict recovery, reader permissions, bulk ingest, investigation preview, and closing/reopening a case across reloads |
