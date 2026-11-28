# NextSOCOps

Standalone single-team SOC case, shift-handoff, and AI-assisted CVE investigation console.

- **Design specification:** [docs/final-impl.md](docs/final-impl.md)
- **Product overview:** [docs/final hackathon-idea.md](docs/final%20hackathon-idea.md)
- **Commit-by-commit roadmap:** [TODO.md](TODO.md)

## Architecture

```text
Browser (SvelteKit static) → NextSOCOps API (Rust / Axum) → PostgreSQL 16
                                    ↕                              ↕
                            OIDC (Keycloak)              Investigation Worker
                                                           → Tavily Search
                                                           → CISA KEV JSON cache
                                                           → distil labs SLM (llama-server / API)
                                                           → Gemini Decision 1
                                                           → Gemini 4 Neon (ENABLE_NEON=true)
```

## Quick Start (Local Development)

1. Copy `.env.example` to `.env` and fill in your provider keys (`TAVILY_API_KEY`, `GCP_GEMINI_API_KEY`).
2. Start infrastructure (PostgreSQL + local Keycloak OIDC realm):
   ```bash
   docker compose up -d
   ```
3. Run the Rust API (from `api/`):
   ```bash
   cargo run --bin nextsocops-api
   ```
4. For local offline SLM inference on 16 GB Apple Silicon, always pass `-c 4096 -np 1` to `llama-server` to prevent KV-cache swap:
   ```bash
   llama-server -m nextsocops-4b-it2.gguf --jinja -c 4096 -np 1 \
     --host 127.0.0.1 --port 8080 \
     --chat-template-kwargs '{"enable_thinking": false}'
   ```

## Milestone 1 (Offline Evidence Extractor)

The Milestone 1 offline `Qwen3.5-4B` (`0.9014` vs `0.8906` teacher, `2.6 GB` `Q4_K_M`, M5 `p50 = 1,605 ms`) and `Qwen3.5-2B` (`1.2 GB`, `p50 = 489 ms`) models and run logs live in `hackathon-mds/distil-hackathon/nextsocops-m1/`.
