use chrono::{Duration, Utc};
use clap::Parser;
use nextsocops_api::config::ClickHouseSettings;
use nextsocops_api::storage::clickhouse::{ChFindingRow, ClickHouseClient};
use nextsocops_api::storage::outbox::{
    enqueue_outbox_tx, finding_outbox_payload, flush_outbox_batch,
    insert_case_event_with_outbox_tx, OutboxTopic,
};
use nextsocops_api::storage::postgres as db;
use serde_json::json;
use sqlx::PgConnection;
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "seed",
    about = "Seed synthetic NextSOCOps findings and cases for a provisioned team"
)]
struct Cli {
    #[arg(long, default_value = "NextSOCOps Team")]
    team_name: String,
}

struct SeedFinding {
    id: &'static str,
    source_label: &'static str,
    hours_ago: i64,
    summary: &'static str,
    source_reference: Option<&'static str>,
    cve_id: Option<&'static str>,
}

struct SeedCase {
    id: &'static str,
    title: &'static str,
    priority: &'static str,
    assign_to_analyst_b: bool,
    linked_finding_ids: &'static [&'static str],
}

const SEED_FINDINGS: &[SeedFinding] = &[
    // Representative compromised-account scenario (3 linked + 1 unrelated unlinked)
    SeedFinding {
        id: "a1000000-0000-4000-8000-000000000001",
        source_label: "Mail Gateway",
        hours_ago: 6,
        summary: "Fictional user account clicked a look-alike invoice link hosted on an uncategorized domain.",
        source_reference: Some("MSG-2026-88412"),
        cve_id: None,
    },
    SeedFinding {
        id: "a1000000-0000-4000-8000-000000000002",
        source_label: "IdP Audit Log",
        hours_ago: 5,
        summary: "Unusual sign-in for the same fictional account from a new ASN 4 minutes after the link click; MFA challenge succeeded via push.",
        source_reference: Some("IDP-2026-19204"),
        cve_id: None,
    },
    SeedFinding {
        id: "a1000000-0000-4000-8000-000000000003",
        source_label: "Mailbox Audit",
        hours_ago: 5,
        summary: "New mailbox forwarding rule created targeting an external webmail address with delete-copy enabled.",
        source_reference: Some("MBX-2026-55011"),
        cve_id: None,
    },
    SeedFinding {
        id: "a1000000-0000-4000-8000-000000000004",
        source_label: "Backup Scheduler",
        hours_ago: 4,
        summary: "Routine nightly backup job completed normally on file-store-02 (unrelated baseline activity).",
        source_reference: Some("BKP-2026-00912"),
        cve_id: None,
    },
    // 4 CVE scenarios
    SeedFinding {
        id: "a2000000-0000-4000-8000-000000000001",
        source_label: "Asset Inventory",
        hours_ago: 3,
        summary: "Internet-facing bastion host runs upstream OpenSSH 9.6p1 on Debian bookworm with default LoginGraceTime.",
        source_reference: Some("INV-SSH-01"),
        cve_id: Some("CVE-2024-6387"),
    },
    SeedFinding {
        id: "a2000000-0000-4000-8000-000000000002",
        source_label: "Package Scanner",
        hours_ago: 3,
        summary: "Ubuntu 22.04 LTS host reports libssl3 package version 3.0.2-0ubuntu1.17.",
        source_reference: Some("PKG-SSL-14"),
        cve_id: Some("CVE-2024-5535"),
    },
    SeedFinding {
        id: "a2000000-0000-4000-8000-000000000003",
        source_label: "Web Tier Telemetry",
        hours_ago: 2,
        summary: "Apache HTTP Server 2.4.59 observed on reverse-proxy tier; mod_proxy and RewriteRule configuration not yet collected.",
        source_reference: Some("WEB-HTTP-08"),
        cve_id: Some("CVE-2024-38476"),
    },
    SeedFinding {
        id: "a2000000-0000-4000-8000-000000000004",
        source_label: "Perimeter Alert",
        hours_ago: 1,
        summary: "Edge VPN appliance identified as Ivanti Connect Secure; exact firmware version was omitted from the alert payload.",
        source_reference: Some("VPN-EDGE-03"),
        cve_id: Some("CVE-2024-21887"),
    },
];

const SEED_CASES: &[SeedCase] = &[
    SeedCase {
        id: "c1000000-0000-4000-8000-000000000001",
        title: "Suspected phishing account takeover with mailbox forwarding rule",
        priority: "high",
        assign_to_analyst_b: true,
        linked_finding_ids: &[
            "a1000000-0000-4000-8000-000000000001",
            "a1000000-0000-4000-8000-000000000002",
            "a1000000-0000-4000-8000-000000000003",
        ],
    },
    SeedCase {
        id: "c2000000-0000-4000-8000-000000000001",
        title: "Bastion OpenSSH exposure triage (CVE-2024-6387)",
        priority: "critical",
        assign_to_analyst_b: true,
        linked_finding_ids: &["a2000000-0000-4000-8000-000000000001"],
    },
    SeedCase {
        id: "c2000000-0000-4000-8000-000000000002",
        title: "Ubuntu OpenSSL backport verification (CVE-2024-5535)",
        priority: "medium",
        assign_to_analyst_b: false,
        linked_finding_ids: &["a2000000-0000-4000-8000-000000000002"],
    },
    SeedCase {
        id: "c2000000-0000-4000-8000-000000000003",
        title: "Reverse-proxy Apache configuration applicability (CVE-2024-38476)",
        priority: "medium",
        assign_to_analyst_b: false,
        linked_finding_ids: &["a2000000-0000-4000-8000-000000000003"],
    },
    SeedCase {
        id: "c2000000-0000-4000-8000-000000000004",
        title: "Edge VPN KEV triage with missing firmware version (CVE-2024-21887)",
        priority: "critical",
        assign_to_analyst_b: true,
        linked_finding_ids: &["a2000000-0000-4000-8000-000000000004"],
    },
];

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();

    let database_url = std::env::var("DATABASE_URL")
        .map_err(|_| "DATABASE_URL environment variable is required")?;
    let pool = db::connect_pool(&database_url).await?;
    db::run_migrations(&pool).await?;

    let mut tx = pool.begin().await?;
    let (team_id, analyst_a, analyst_b) = resolve_analysts(&mut tx, &cli.team_name).await?;
    let now = Utc::now();

    for f in SEED_FINDINGS {
        let fid = Uuid::parse_str(f.id)?;
        let observed = now - Duration::hours(f.hours_ago);
        let inserted = sqlx::query(
            r#"
            INSERT INTO findings (id, team_id, source_label, observed_at, summary, source_reference, cve_id, created_by, created_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            ON CONFLICT (id) DO NOTHING
            "#,
        )
        .bind(fid)
        .bind(team_id)
        .bind(f.source_label)
        .bind(observed)
        .bind(f.summary)
        .bind(f.source_reference)
        .bind(f.cve_id)
        .bind(analyst_a)
        .bind(observed)
        .execute(&mut *tx)
        .await?;

        if inserted.rows_affected() == 0 {
            let owner_team: Uuid =
                sqlx::query_scalar("SELECT team_id FROM findings WHERE id = $1")
                    .bind(fid)
                    .fetch_one(&mut *tx)
                    .await?;
            if owner_team != team_id {
                return Err(format!(
                    "seed finding {fid} already belongs to team {owner_team}, cannot seed into team {team_id}"
                )
                .into());
            }
        } else {
            enqueue_outbox_tx(
                &mut tx,
                OutboxTopic::Finding,
                team_id,
                fid,
                &finding_outbox_payload(&ChFindingRow {
                    team_id,
                    id: fid,
                    source_label: f.source_label.to_string(),
                    observed_at: observed,
                    summary: f.summary.to_string(),
                    source_reference: f.source_reference.map(ToString::to_string),
                    cve_id: f.cve_id.map(ToString::to_string),
                    created_by: analyst_a,
                    created_at: observed,
                }),
            )
            .await?;
        }
    }

    for c in SEED_CASES {
        let cid = Uuid::parse_str(c.id)?;
        let assignee = if c.assign_to_analyst_b {
            Some(analyst_b)
        } else {
            None
        };
        let inserted = sqlx::query(
            r#"
            INSERT INTO cases (id, team_id, title, priority, status, created_by, current_assignee_id, created_at, updated_at)
            VALUES ($1, $2, $3, $4, 'open', $5, $6, NOW(), NOW())
            ON CONFLICT (id) DO NOTHING
            "#,
        )
        .bind(cid)
        .bind(team_id)
        .bind(c.title)
        .bind(c.priority)
        .bind(analyst_a)
        .bind(assignee)
        .execute(&mut *tx)
        .await?;

        if inserted.rows_affected() == 0 {
            let owner_team: Uuid = sqlx::query_scalar("SELECT team_id FROM cases WHERE id = $1")
                .bind(cid)
                .fetch_one(&mut *tx)
                .await?;
            if owner_team != team_id {
                return Err(format!(
                    "seed case {cid} already belongs to team {owner_team}, cannot seed into team {team_id}"
                )
                .into());
            }
        } else {
            insert_case_event_with_outbox_tx(
                &mut tx,
                team_id,
                cid,
                analyst_a,
                None,
                "case_created",
                &json!({ "priority": c.priority, "seeded": true }),
                None,
            )
            .await?;

            if let Some(assignee_id) = assignee {
                insert_case_event_with_outbox_tx(
                    &mut tx,
                    team_id,
                    cid,
                    analyst_a,
                    None,
                    "case_assigned",
                    &json!({
                        "previous_assignee_id": null,
                        "assignee_id": assignee_id,
                        "seeded": true
                    }),
                    None,
                )
                .await?;
            }
        }

        for fid_str in c.linked_finding_ids {
            let fid = Uuid::parse_str(fid_str)?;
            let linked = sqlx::query(
                r#"
                INSERT INTO case_findings (team_id, case_id, finding_id, linked_by, linked_at)
                VALUES ($1, $2, $3, $4, NOW())
                ON CONFLICT (case_id, finding_id) DO NOTHING
                "#,
            )
            .bind(team_id)
            .bind(cid)
            .bind(fid)
            .bind(analyst_a)
            .execute(&mut *tx)
            .await?;

            if linked.rows_affected() > 0 {
                insert_case_event_with_outbox_tx(
                    &mut tx,
                    team_id,
                    cid,
                    analyst_a,
                    None,
                    "finding_linked",
                    &json!({ "finding_id": fid, "seeded": true }),
                    None,
                )
                .await?;
            }
        }
    }

    tx.commit().await?;

    let ch_settings = ClickHouseSettings::from_env()?;
    let ch_flushed = if let Some(ch) = clickhouse_from_settings(&ch_settings)? {
        ch.ensure_schema().await?;
        let mut flushed_total = 0usize;
        for _ in 0..10 {
            let n = flush_outbox_batch(&pool, &ch, 500).await?;
            flushed_total += n;
            if n == 0 {
                break;
            }
        }
        Some(flushed_total)
    } else {
        None
    };

    println!(
        "seeded {} findings and {} cases for team '{}' (team_id={team_id})",
        SEED_FINDINGS.len(),
        SEED_CASES.len(),
        cli.team_name
    );
    if let Some(flushed) = ch_flushed {
        println!(
            "flushed {flushed} ClickHouse outbox rows to database '{}'",
            ch_settings.database
        );
    }
    Ok(())
}

fn clickhouse_from_settings(
    settings: &ClickHouseSettings,
) -> Result<Option<ClickHouseClient>, Box<dyn std::error::Error>> {
    if !settings.enable_clickhouse {
        return Ok(None);
    }
    let client = ClickHouseClient::new(
        &settings.url,
        &settings.database,
        &settings.user,
        settings.password.clone(),
    )?;
    Ok(Some(client))
}

async fn resolve_analysts(
    conn: &mut PgConnection,
    team_name: &str,
) -> Result<(Uuid, Uuid, Uuid), Box<dyn std::error::Error>> {
    let team_id: Uuid = sqlx::query_scalar("SELECT id FROM teams WHERE name = $1")
        .bind(team_name)
        .fetch_optional(&mut *conn)
        .await?
        .ok_or_else(|| {
            format!(
                "team '{team_name}' not found; run `provision dev-keycloak --team-name \"{team_name}\"` first"
            )
        })?;

    let rows: Vec<Uuid> = sqlx::query_scalar(
        r#"
        SELECT id
        FROM members
        WHERE team_id = $1 AND role = 'analyst' AND active = TRUE
        ORDER BY created_at ASC, id ASC
        LIMIT 2
        "#,
    )
    .bind(team_id)
    .fetch_all(&mut *conn)
    .await?;

    if rows.is_empty() {
        return Err(format!(
            "no active analyst members found for team '{team_name}'; run `provision dev-keycloak` first"
        )
        .into());
    }
    let analyst_a = rows[0];
    let analyst_b = rows.get(1).copied().unwrap_or(analyst_a);
    Ok((team_id, analyst_a, analyst_b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextsocops_api::domain::{is_valid_cve_id, MAX_TEXT_FIELD_CHARS, MAX_TITLE_CHARS};
    use std::collections::HashSet;

    #[test]
    fn seed_fixtures_satisfy_schema_constraints() {
        let mut finding_ids = HashSet::new();
        for f in SEED_FINDINGS {
            let uid = Uuid::parse_str(f.id).expect("valid finding UUID");
            assert!(finding_ids.insert(uid), "duplicate seed finding UUID");
            assert!(f.summary.chars().count() <= MAX_TEXT_FIELD_CHARS);
            if let Some(cve) = f.cve_id {
                assert!(is_valid_cve_id(cve), "invalid seed CVE: {cve}");
            }
        }
        for c in SEED_CASES {
            Uuid::parse_str(c.id).expect("valid case UUID");
            assert!(c.title.chars().count() <= MAX_TITLE_CHARS);
            for fid_str in c.linked_finding_ids {
                let fid = Uuid::parse_str(fid_str).expect("valid linked UUID");
                assert!(finding_ids.contains(&fid), "dangling linked finding");
            }
        }
    }

    #[test]
    fn clickhouse_from_settings_respects_enable_flag_and_custom_settings() {
        let lookup_from = |pairs: &[(&str, &str)]| {
            let map: std::collections::HashMap<String, String> = pairs
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            ClickHouseSettings::from_lookup(move |k| map.get(k).cloned()).unwrap()
        };

        // Disabled by default (does not require OIDC_CLIENT_SECRET or DATABASE_URL)
        let disabled = lookup_from(&[]);
        assert!(clickhouse_from_settings(&disabled).unwrap().is_none());

        let explicit_false = lookup_from(&[("ENABLE_CLICKHOUSE", "false")]);
        assert!(clickhouse_from_settings(&explicit_false).unwrap().is_none());

        // Enabled with defaults
        let defaults = lookup_from(&[("ENABLE_CLICKHOUSE", "true")]);
        let ch_default = clickhouse_from_settings(&defaults)
            .unwrap()
            .expect("ClickHouseClient when ENABLE_CLICKHOUSE=true");
        assert_eq!(ch_default.base_url(), "http://127.0.0.1:8123");
        assert_eq!(ch_default.database(), "nextsocops");

        // Enabled with custom URL and DB
        let custom = lookup_from(&[
            ("ENABLE_CLICKHOUSE", "true"),
            ("CLICKHOUSE_URL", "https://ch.internal:8443/"),
            ("CLICKHOUSE_DB", "soc_lake_01"),
            ("CLICKHOUSE_USER", "ingest"),
            ("CLICKHOUSE_PASSWORD", "pw-123"),
        ]);
        let ch_custom = clickhouse_from_settings(&custom)
            .unwrap()
            .expect("ClickHouseClient with custom settings");
        assert_eq!(ch_custom.base_url(), "https://ch.internal:8443");
        assert_eq!(ch_custom.database(), "soc_lake_01");
    }
}
