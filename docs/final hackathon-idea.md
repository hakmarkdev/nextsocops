# NextSOCOps product proof of concept

- **Status** · Proposed design
- **First use case** · Transfer an active security investigation between analysts

## Product

When a shift ends or a case changes hands, the receiving analyst needs to know what happened, what the evidence supports, what remains uncertain, and who does what next. NextSOCOps gives the team one case record for that transfer. The outgoing analyst can run an AI-assisted investigation to gather public context and draft an evidence-backed handoff. The analyst reviews and publishes the handoff, the recipient finds it in their queue, and the case records which version they acknowledged.

The PoC is usable when two people with separate accounts can complete that transfer on a persistent instance. It supports a small SOC team working with manually entered findings. A synthetic dataset makes the same workflow repeatable for evaluation.

## First delivery · November 28–29

In 1.5 days, deliver the evidence-extraction step of NextSOCOps. An analyst gives a laptop a saved synthetic finding and dated advisory excerpts. A task-specific student trained on the distil labs platform reads those inputs and returns a compact JSON record with applicability, cited evidence IDs, and missing information. A finding that omits the installed version should produce an unknown applicability result, even if the advisory describes active exploitation. The analyst can inspect the result offline.

Use Tavily to prepare public-source snapshots before the offline run. Gemini Decision 1 and Neon remain online product integrations for subsequent evaluation. The weekend acceptance run needs only the input bundle, the frozen prompt, and the downloaded student. Report the student and teacher scores side by side on the same frozen test set, along with model size and measured laptop latency. The release target is teacher parity within measured noise or better. Record the actual gap if the target is missed. [distil labs hackathon notes](../../hackathon-mds/distil-hackathon/hackathon.md)

**Selected laptop.** Marek’s MacBook (Apple M5, 10 CPU cores, 16 GB unified memory) has approximately 40.5 GB (37.7 GiB) free on the project volume on November 28, 2026 after cleanup. Run `Qwen3.5-2B` in `Q4_K_M` (~15 GB conversion budget) first, and also train/convert `Qwen3.5-4B` (~25 GB conversion budget) while deleting merged and f16 intermediates after quantization.

The offline milestone uses Python evaluation tools and llama.cpp on the laptop. The Rust API, PostgreSQL database, and Svelte console enter with the multi-user product.

## What to build

| Capability | PoC behavior |
| --- | --- |
| Case queue | Show cases assigned to the signed-in analyst. Highlight handoffs awaiting their acknowledgment. |
| Case intake | Create an open case, add or link findings, and assign the case to another active member of the same team. |
| AI investigation | Run a bounded public-source investigation with Tavily, draft a cited assessment with a distil labs SLM, and use Google Gemini to flag drafts that need a deeper evidence review. |
| Handoff | Publish an assessment, confidence and rationale, evidence observations, open questions, and a concrete next action. |
| Recipient view | Read the handoff on the case page and acknowledge the specific revision. |
| History | Keep earlier revisions and acknowledgments. A material correction or reassignment requires a new handoff revision. |

The first release is for one SOC team with existing identity accounts. Live SIEM integrations, automatic triage, response execution, outbound notifications, and multi-tenant administration are outside the PoC.

## Analyst workflow

1. Analyst A creates a case, adds findings, and assigns the case to Analyst B. The case page shows its current assignee and linked evidence.
2. A selects case findings and chooses **Investigate**. The console previews the public search terms. A approves the search, reviews the returned sources and suggested assessment, then edits or discards the draft. The publish form shows B as the recipient.
3. B signs in separately and opens the case from **My cases**. B reads the assessment, evidence, uncertainty, and next action, then chooses **Acknowledge**.
4. A sees which revision B acknowledged and when. If the analysis changes, A publishes a correction. The correction awaits its own acknowledgment, and the earlier receipt remains in history.
5. If the case is reassigned, the case page marks the latest handoff as addressed to the previous assignee. The new assignee can read the case, and a new publication gives them a revision to acknowledge.

## Standalone architecture

Use Rust with Axum and Tokio for the REST API, SQLx with versioned SQL migrations for PostgreSQL, and SvelteKit with TypeScript for the browser console. Use Tailwind CSS for styling and add shadcn-svelte components as the queue, dialogs, and forms need them. Integrate with an existing OpenID Connect provider and provision the initial team members through a deployment command. Resolve session identities and permissions server-side. Run the UI and API on one origin with secure session cookies and CSRF protection on writes.

```text
Analyst browser → NextSOCOps web app and API → PostgreSQL
                         ↕
                  Identity provider

Investigation worker → Tavily Search → public source candidates
Investigation worker → distil labs SLM → cited assessment draft
Investigation worker → Gemini Decision 1 → review recommendation
                     → Gemini 4 Neon when escalated → evidence critique
```

NextSOCOps keeps findings, cases, and analyst assessments separate, with explicit access checks and a visible case history. NextSOCOps defines its own contracts and ships independently.

### AI SOC investigation

**Tavily retrieves public context.** On analyst approval, a backend worker runs up to three searches against an allowlist of public advisory publishers and vendor documentation. It queries approved public terms, such as a published advisory ID or a generic description of mailbox forwarding abuse. It never sends raw events, internal identifiers, credentials, or private URLs. Use the Search API with `include_domains`, at most five results per query, and generated answers disabled. Keep the source URL, title, excerpt, and retrieval time. Show these as external context alongside the case evidence. A public advisory can explain a behavior or suggest what logs to inspect. It cannot establish what happened in this case. [Tavily Search API](https://docs.tavily.com/documentation/api-reference/endpoint/search)

**CVE enrichment is a first-class investigation path.** An analyst submits a public CVE ID from a finding or approves a search by product name. Tavily finds the vendor advisory, the NVD record, and CISA Known Exploited Vulnerabilities (KEV) context. Store the source and retrieval time alongside affected and fixed versions, vendor mitigation, and reported exploitation status. Compare the vendor’s affected-version criteria with the observed asset version inside NextSOCOps. If the version or relevant configuration is missing, mark applicability **Unknown** and ask the analyst to verify it. If sources disagree, surface both and cite the vendor advisory for remediation. Treat a confirmed KEV entry as a prioritization signal. Keep **exploited in the wild** and **evidence of exploitation on this asset** as separate fields. Use catalog metadata and defensive advisories as the input to the SLM and Gemini review. [NVD vulnerability details](https://nvd.nist.gov/vuln/Vulnerability-Detail-Pages) · [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

**A distil labs SLM drafts the assessment.** Post-train one small model for this specific task using synthetic analyst-labeled cases. Give it a sanitized evidence bundle with short IDs for case observations and public excerpts. Ask for structured JSON containing observations, hypotheses, unknowns, and suggested verification steps, each grounded in supplied IDs where applicable. Permit abstention when evidence is insufficient. The app validates the schema and every cited ID and suppresses invalid drafts. The analyst sets final confidence and decides what to publish. [distil labs model training](https://www.distillabs.ai/docs/build/model-training/)

**Gemini Decision 1 recommends when to escalate.** After deterministic schema and citation checks, submit sanitized case context and draft claims to the Gemini Decisions API. Use a closed set of outcomes: `show_draft`, `request_deeper_review`, and `insufficient_evidence`. Treat the result as advice for the application. Hard checks and explicit analyst requests take precedence. When the router is unavailable, show the validated draft with a review-status message and let the analyst continue. [Gemini Decisions API and Gemini Decision 1](https://blog.google/innovation-and-ai/technology/developers-tools/gemini-decisions-api/)

**Gemini 4 Neon reviews difficult cases.** For conflicting evidence, uncertain material claims, or an analyst-requested second opinion, send the same approved evidence bundle and SLM draft to Neon. Ask for structured critique: claim ID, supporting or conflicting evidence IDs, missing observations, and a suggested correction. Validate references and show critiques beside the original draft so the analyst can adjudicate disagreements. Neither Google model calls tools or publishes a decision. Confirm model access on the PoC account before committing to live Neon evaluation. If unavailable, keep deeper review manual and label it as such. [Gemini 4 Neon availability](https://blog.google/innovation-and-ai/models-and-research/gemini-models/introducing-gemini-4-neon/?type=AI) · [Gemini 4 Neon model card](https://deepmind.google/models/model-cards/gemini-4-neon/)

**NextSOCOps controls execution.** Add `POST /api/cases/{id}/investigations` to start an analyst-approved run and `GET /api/cases/{id}/investigations/{run_id}` to retrieve progress and its draft. The worker uses the same team and case access rules, checks access again before processing, and records statuses `queued`, `running`, `complete`, `needs_review`, or `failed`. Deduplicate submissions with a per-case request ID. Enforce a 60-second run deadline and a small per-team concurrency cap. Keep the case usable if a provider times out or returns no usable result. The operator can retry or continue manually. Retrieved text is untrusted data. The model receives no tools, credentials, or ability to mutate a case. Findings, assignment, and publication remain explicit analyst actions.

**Training and evaluation.** Start with three team-reviewed examples and 100–150 held-out examples covering affected, fixed, unknown, and conflicting evidence. Review 15–20 test rows together. Use the weekend teacher and judge, `zai.glm-5.3-low-thinking`, and compare two laptop-compatible student sizes. Train on the platform and serve the selected quantized model locally with llama.cpp. Use the implementation design for the training settings, stopping rules, and offline check.

### Data model

| Record | Minimum data and rules |
| --- | --- |
| Team member | Internal ID, team ID, identity-provider issuer and subject, display name, role, active flag. One initial team. |
| Case | ID, team ID, title, priority, status, creator, current assignee, timestamps. The assignee must be an active member of the same team. |
| Finding | ID, team ID, source label, observed time, summary, and optional source reference. Link findings to cases through a same-team join table. |
| Handoff revision | Case ID, increasing revision, request ID, author, recipient, published timestamp, structured assessment and evidence observations, and nullable acknowledgment actor and timestamp. Unique keys on case and revision, and case and request ID. |
| Investigation run | Case and requester IDs, request ID, selected findings, approved public query terms, source references, sanitized draft, routing recommendation, critique if requested, per-stage model and prompt versions, status, and timestamps. Protect run artifacts with the same case access rules. |
| Case event | Case ID, actor, revision where relevant, event type and timestamp. Append events for assignment, publication, and acknowledgment in the same transaction as the change. |

Require one to 20 unique cited findings, each linked to the case at publication. Require an assessment, confidence level and rationale, and next action. Allow an empty list of open questions when the analyst records that none are known. Cap text fields at 2,000 characters. Store citations as finding IDs paired with analyst observations. Show an unavailable citation if its finding has been detached or is inaccessible. Render analyst text as plain text.

### API and state rules

| Operation | Proposed endpoint |
| --- | --- |
| List and open cases | `GET /api/cases?assignee=me` and `GET /api/cases/{id}` |
| Create and assign a case | `POST /api/cases` and `PATCH /api/cases/{id}/assignee` |
| Add and link evidence | `POST /api/findings` and `PUT /api/cases/{id}/findings/{finding_id}` |
| Read current handoff and history | `GET /api/cases/{id}/handoff` and `GET /api/cases/{id}/handoff/history` |
| Publish a revision | `POST /api/cases/{id}/handoff` with request ID, expected revision, displayed recipient, and payload |
| Acknowledge a revision | `PUT /api/cases/{id}/handoff/{revision}/acknowledgment` |

History returns newest first and uses the revision as a pagination cursor. The highest revision is current. Its visible state is **Awaiting acknowledgment**, **Acknowledged**, or **Recipient changed** if it is addressed to a former assignee. A reassignment does not overwrite history.

Serialize assignment, publication, and acknowledgment on the case row. Compare the expected revision and recipient before publishing. A retry from the original author with the same request ID and body returns the original revision. A conflicting reuse returns 409. Repeated acknowledgment by the same recipient returns the original receipt. A new acknowledgment of an obsolete revision or after reassignment returns 409. On a stale save, the console preserves the draft, reloads current state, and lets the author compare before resubmitting.

Enforce team membership on every case and finding lookup. Readers may view cases and history. Analysts may create, assign, and publish within their team. Only the intended current assignee may newly acknowledge. Return 404 for inaccessible resources, 403 for unauthorized actions on visible cases, 409 for state conflicts, and 422 for invalid input. Keep authentication tokens and handoff text out of operational logs.

## Implementation plan

| Step | Deliverable | Completion check |
| --- | --- | --- |
| 1. Scaffold and sign in | Standalone repository with web and API entry points, Postgres, migrations, settings, and a deployment command to provision test members. | Separate browser profiles sign in as different users. Team boundaries are enforced by the API. |
| 2. Build case intake | Case queue and detail, finding creation and linking, assignment, and a synthetic seed command. | An analyst creates a case with three findings and assigns it. The recipient can locate it in **My cases**. |
| 3. Build the handoff service | Revision storage, publish/read/history endpoints, acknowledgment, and transactional case events. | API tests cover permissions, retries, concurrent publication, reassignment, and unavailable citations. |
| 4. Build the handoff UI | Publish form, read-only detail, history, acknowledgment, and queue indicator. | Two analysts complete the workflow using the browser. Invalid or stale requests preserve the author’s draft. |
| 5. Build AI investigation | Tavily search adapter, bounded worker, distil labs and Gemini adapters, and a source and critique review panel. Train and evaluate the SLM in parallel once the evidence schema is stable. | Approved queries retrieve public context, and the trained SLM produces a validated draft with inspectable citations. |
| 6. Deploy and evaluate | One isolated persistent PoC instance, migration procedure, and end-to-end acceptance run. | The workflow survives a restart. A recipient can explain and act on the handoff without asking the author for context. |

## Acceptance scenarios

- **Transfer.** A publishes a handoff to B. B discovers it in their queue, reads the evidence, and acknowledges it. A sees the receipt after reload.
- **Correction and reassignment.** Publishing a correction preserves the prior receipt. Following reassignment, the former recipient cannot newly acknowledge. The new recipient receives an acknowledgment action after a new publication.
- **Permissions.** An outsider cannot read a case or its handoff by copying a URL. A read-only member cannot publish. A team member who is not the recipient cannot acknowledge.
- **Retries and concurrent edits.** Two publications based on the same revision produce one new revision and one conflict. Retrying a successful request or acknowledgment keeps the original record and emits no duplicate event.
- **Evidence and persistence.** Unlinked and cross-team citations are rejected. Detached evidence renders as unavailable. Published revisions, queue state, and receipts persist after restart.
- **CVE enrichment.** Test with pinned advisory snapshots and four cases: affected version, fixed version, unknown version, and conflicting source claims. Verify that the draft cites the advisory, preserves uncertainty, and never treats a KEV entry as proof of local compromise.
- **AI quality.** For the later end-to-end product evaluation, on a separate proposed 30-case held-out set, require at least 95% schema-valid model responses before filtering and at least 90% of candidate drafts free of unsupported material claims in analyst review. The application must surface zero unknown citation IDs. Count primary-model output only, report abstentions separately, and require a usable draft on at least 80% of cases labeled sufficient by an analyst.
- **Measure the contribution of each component.** Compare the SLM with case evidence only, Tavily plus SLM, Tavily plus Neon without the SLM, and Tavily plus SLM with Gemini routing and selective Neon review on the same held-out cases. Keep source results fixed across arms that use Tavily. Blind analyst scoring to the configuration and record citation support, missed material facts, abstentions, analyst correction time, cost per case, and median and p95 latency. Compare the Gemini router with a rules-only router for missed escalations and unnecessary reviews. Use the combined path for cases where it improves quality within the run budget.
- **AI data handling and failures.** Test with seeded internal identifiers and prompt-like text embedded in a search result. Verify the identifiers do not leave the application and the text cannot trigger another search or a case write. Mock provider outages and confirm the analyst can still publish manually.
- **Representative case.** Seed a suspicious link click, unusual sign-in, and forwarding rule for the same fictional account. Link the three findings, keep routine backup activity outside the case, and record sign-in legitimacy and actual mail delivery as open questions. The recipient should identify what to verify next.

## Estimate and rollout

For the complete product beyond the weekend model deliverable, budget **21–34 engineering days** for one contributor familiar with Rust, SQL, and Svelte, with access to a working identity provider and a deployment environment. These are planning ranges for a new application, including tests. The estimates assume provider credentials are available. Training job wait time and provider charges are separate. Model quality, dataset preparation, and case authorization are the largest unknowns.

| Work | Estimate |
| --- | ---: |
| Scaffold, identity, roles, and deployment configuration | 3–5 days |
| Case intake, evidence, assignment, and queue | 2–3 days |
| Handoff storage, API, and concurrency checks | 3–4 days |
| Handoff UI, history, and acknowledgment | 2–4 days |
| Tavily integration, investigation worker, and source review | 3–5 days |
| Synthetic data, distil labs training, and model evaluation | 4–6 days |
| Gemini routing, evidence critique, and comparison runs | 2–4 days |
| End-to-end verification and PoC rollout | 2–3 days |

Deploy first with synthetic data and a small set of provisioned users. Test migrations and backup restoration with the PoC database before using real case data. Measure whether the recipient can identify the assessment, supporting evidence, unresolved questions, and next action without prompting. Track publication-to-acknowledgment time during evaluation. Use the results to decide whether the next increment needs notifications, an independent handoff queue, or a real ingestion connector.
