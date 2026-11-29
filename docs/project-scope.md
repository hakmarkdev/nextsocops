# NextSOCOps project scope

NextSOCOps helps a security operations team pass a case between shifts. The outgoing analyst records their assessment and supporting findings. The incoming analyst can see exactly which revision needs acknowledgment and which questions remain open.

## Try the two workflows

**Hand a case to the next shift.** Sign in as Analyst A, create a case, attach a finding, assign Analyst B and publish a handoff with a cited observation and next action. In a second browser session, sign in as B and acknowledge the revision. A can see the receipt and publish a correction without overwriting the previous revision. A reader can inspect the case and handoff history. This workflow runs locally without AI credentials. [Deployment guide](project-deploy.md)

**Assess whether a CVE applies to an asset.** The offline demonstration takes a saved finding and advisory bundle and returns an applicability label, citations and missing local facts. For example, a KEV listing establishes known exploitation, but an unknown installed version can still leave local applicability unresolved. In the connected console, an analyst previews public search terms, requests an investigation and reviews the resulting evidence before using it in a handoff. [Offline proof](../distillabs-slm-nextsocops-m1/README.md)

## What the submission covers

| Capability | Observable outcome |
| --- | --- |
| Case ownership and findings | Analysts search and link team findings, change the assignee, close a case and reopen it. Readers have a read-only view. |
| Reliable handoffs | Parallel edits surface a revision conflict and preserve the draft. A receipt identifies the recipient and revision. Detached findings have their source details masked. |
| Telemetry | Bulk ingest and filtered search feed a case workflow. The queue shows team-level findings, handoff and investigation metrics. |
| Analyst-reviewed investigations | Public enrichment and model stages record their outcomes. Analysts can continue the manual workflow when evidence or a provider is unavailable. |

The project targets single-team case coordination. Enterprise SIEM replacement, autonomous remediation and production rollout are outside the submission scope. The offline benchmark uses synthetic evidence and measures the three-field extractor. Product-level routing has a separate evaluation harness. [Implementation](project-implementation.md) · [Product evaluation](../eval/README.md)
