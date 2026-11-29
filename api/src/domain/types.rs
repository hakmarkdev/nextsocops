use crate::auth::MemberRole;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Priority {
    Low,
    Medium,
    High,
    Critical,
}

impl Priority {
    pub fn as_str(&self) -> &'static str {
        match self {
            Priority::Low => "low",
            Priority::Medium => "medium",
            Priority::High => "high",
            Priority::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "low" => Some(Priority::Low),
            "medium" => Some(Priority::Medium),
            "high" => Some(Priority::High),
            "critical" => Some(Priority::Critical),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    Open,
    Closed,
}

impl CaseStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            CaseStatus::Open => "open",
            CaseStatus::Closed => "closed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "open" => Some(CaseStatus::Open),
            "closed" => Some(CaseStatus::Closed),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceLevel {
    Low,
    Medium,
    High,
}

impl ConfidenceLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            ConfidenceLevel::Low => "low",
            ConfidenceLevel::Medium => "medium",
            ConfidenceLevel::High => "high",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffState {
    AwaitingAcknowledgment,
    Acknowledged,
    RecipientChanged,
}

/// Computes the display state for a handoff revision.
/// Reassignment takes precedence over acknowledgment status per design spec.
pub fn compute_handoff_state(
    recipient_id: Uuid,
    current_assignee_id: Option<Uuid>,
    acknowledged_at: Option<DateTime<Utc>>,
) -> HandoffState {
    if current_assignee_id != Some(recipient_id) {
        HandoffState::RecipientChanged
    } else if acknowledged_at.is_some() {
        HandoffState::Acknowledged
    } else {
        HandoffState::AwaitingAcknowledgment
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberSummary {
    pub id: Uuid,
    pub display_name: String,
    pub role: MemberRole,
    pub active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseListItem {
    pub id: Uuid,
    pub title: String,
    pub priority: Priority,
    pub status: CaseStatus,
    pub created_by: Uuid,
    pub current_assignee_id: Option<Uuid>,
    pub current_assignee_name: Option<String>,
    pub latest_revision: Option<i32>,
    pub handoff_state: Option<HandoffState>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FindingView {
    pub id: Uuid,
    pub source_label: String,
    pub observed_at: DateTime<Utc>,
    pub summary: String,
    pub source_reference: Option<String>,
    pub cve_id: Option<String>,
    pub created_by: Uuid,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseEventView {
    pub id: Uuid,
    pub actor_id: Uuid,
    pub actor_name: String,
    pub revision: Option<i32>,
    pub event_type: String,
    pub details: serde_json::Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaseDetailResponse {
    pub id: Uuid,
    pub title: String,
    pub priority: Priority,
    pub status: CaseStatus,
    pub created_by: Uuid,
    pub current_assignee_id: Option<Uuid>,
    pub current_assignee_name: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub findings: Vec<FindingView>,
    pub events: Vec<CaseEventView>,
    pub team_members: Vec<MemberSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffCitationView {
    pub finding_id: Uuid,
    pub observation: String,
    pub available: bool,
    pub source_label: Option<String>,
    pub summary: Option<String>,
    pub source_reference: Option<String>,
    pub cve_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoffRevisionView {
    pub case_id: Uuid,
    pub revision: i32,
    pub request_id: Uuid,
    pub author_id: Uuid,
    pub author_name: String,
    pub recipient_id: Uuid,
    pub recipient_name: String,
    pub published_at: DateTime<Utc>,
    pub assessment: String,
    pub confidence_level: ConfidenceLevel,
    pub confidence_rationale: String,
    pub next_action: String,
    pub open_questions: Vec<String>,
    pub citations: Vec<HandoffCitationView>,
    pub acknowledged_by: Option<Uuid>,
    pub acknowledged_by_name: Option<String>,
    pub acknowledged_at: Option<DateTime<Utc>>,
    pub state: HandoffState,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcknowledgmentResponse {
    pub case_id: Uuid,
    pub revision: i32,
    pub acknowledged_by: Uuid,
    pub acknowledged_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_state_precedence_rules() {
        let recipient = Uuid::new_v4();
        let other = Uuid::new_v4();
        let now = Utc::now();

        assert_eq!(
            compute_handoff_state(recipient, Some(recipient), None),
            HandoffState::AwaitingAcknowledgment
        );
        assert_eq!(
            compute_handoff_state(recipient, Some(recipient), Some(now)),
            HandoffState::Acknowledged
        );
        // Reassignment takes precedence even when previously acknowledged
        assert_eq!(
            compute_handoff_state(recipient, Some(other), Some(now)),
            HandoffState::RecipientChanged
        );
        assert_eq!(
            compute_handoff_state(recipient, None, None),
            HandoffState::RecipientChanged
        );
    }

    #[test]
    fn enum_parsers_validate_values() {
        assert_eq!(Priority::parse("critical"), Some(Priority::Critical));
        assert_eq!(Priority::parse("urgent"), None);
        assert_eq!(CaseStatus::parse("open"), Some(CaseStatus::Open));
        assert_eq!(CaseStatus::parse("archived"), None);
    }
}
