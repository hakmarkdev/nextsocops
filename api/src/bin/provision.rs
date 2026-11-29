use clap::{Parser, Subcommand, ValueEnum};
use nextsocops_api::db;
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "provision",
    about = "Provision NextSOCOps SOC teams and bind OIDC identities to roles"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum RoleArg {
    Analyst,
    Reader,
}

impl RoleArg {
    fn as_str(&self) -> &'static str {
        match self {
            RoleArg::Analyst => "analyst",
            RoleArg::Reader => "reader",
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Create or update one team and bind a single OIDC member identity
    Member {
        #[arg(long, default_value = "NextSOCOps Team")]
        team_name: String,
        #[arg(long)]
        issuer: String,
        #[arg(long)]
        subject: String,
        #[arg(long)]
        display_name: String,
        #[arg(long, value_enum)]
        role: RoleArg,
        #[arg(long, default_value_t = false)]
        inactive: bool,
    },
    /// Provision the default team and all 3 local Docker Compose Keycloak users
    DevKeycloak {
        #[arg(long, default_value = "NextSOCOps Team")]
        team_name: String,
        #[arg(long, default_value = "http://localhost:8081/realms/nextsocops")]
        issuer: String,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();
    let cli = Cli::parse();

    let database_url = std::env::var("DATABASE_URL")
        .map_err(|_| "DATABASE_URL environment variable is required")?;
    let pool = db::connect_pool(&database_url).await?;

    match cli.command {
        Commands::Member {
            team_name,
            issuer,
            subject,
            display_name,
            role,
            inactive,
        } => {
            let team_id = upsert_team(&pool, &team_name).await?;
            let member_id = upsert_member(
                &pool,
                team_id,
                issuer.trim_end_matches('/'),
                &subject,
                &display_name,
                role.as_str(),
                !inactive,
            )
            .await?;
            println!(
                "provisioned member_id={member_id} team_id={team_id} role={} active={}",
                role.as_str(),
                !inactive
            );
        }
        Commands::DevKeycloak { team_name, issuer } => {
            let issuer = issuer.trim_end_matches('/');
            let team_id = upsert_team(&pool, &team_name).await?;
            let defaults = [
                (
                    "11111111-1111-4111-8111-111111111111",
                    "Alice Chen (Analyst A)",
                    "analyst",
                ),
                (
                    "22222222-2222-4222-8222-222222222222",
                    "Bob Patel (Analyst B)",
                    "analyst",
                ),
                (
                    "33333333-3333-4333-8333-333333333333",
                    "Carol Diaz (Reader)",
                    "reader",
                ),
            ];
            for (subject, display_name, role) in defaults {
                let member_id =
                    upsert_member(&pool, team_id, issuer, subject, display_name, role, true)
                        .await?;
                println!(
                    "provisioned member_id={member_id} team_id={team_id} subject={subject} role={role}"
                );
            }
        }
    }

    Ok(())
}

async fn upsert_team(pool: &PgPool, name: &str) -> Result<Uuid, sqlx::Error> {
    if let Some(id) = sqlx::query_scalar::<_, Uuid>("SELECT id FROM teams WHERE name = $1")
        .bind(name)
        .fetch_optional(pool)
        .await?
    {
        return Ok(id);
    }

    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO teams (id, name) VALUES ($1, $2)")
        .bind(id)
        .bind(name)
        .execute(pool)
        .await?;
    Ok(id)
}

async fn upsert_member(
    pool: &PgPool,
    team_id: Uuid,
    issuer: &str,
    subject: &str,
    display_name: &str,
    role: &str,
    active: bool,
) -> Result<Uuid, sqlx::Error> {
    let id = Uuid::new_v4();
    let returned: Uuid = sqlx::query_scalar(
        r#"
        INSERT INTO members (id, team_id, issuer, subject, display_name, role, active)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        ON CONFLICT (issuer, subject) DO UPDATE
        SET team_id = EXCLUDED.team_id,
            display_name = EXCLUDED.display_name,
            role = EXCLUDED.role,
            active = EXCLUDED.active
        RETURNING id
        "#,
    )
    .bind(id)
    .bind(team_id)
    .bind(issuer)
    .bind(subject)
    .bind(display_name)
    .bind(role)
    .bind(active)
    .fetch_one(pool)
    .await?;
    Ok(returned)
}
