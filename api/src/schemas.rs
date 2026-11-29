use crate::models::{ApiError, CaseStatus, ConfidenceLevel, Priority};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::sync::OnceLock;
use uuid::Uuid;

pub const MAX_TITLE_CHARS: usize = 200;
pub const MAX_SOURCE_LABEL_CHARS: usize = 120;
pub const MAX_SOURCE_REF_CHARS: usize = 500;
pub const MAX_TEXT_FIELD_CHARS: usize = 2000;
pub const MAX_CITATIONS: usize = 20;
pub const MAX_OPEN_QUESTIONS: usize = 20;
pub const MAX_BULK_INGEST_ITEMS: usize = 1000;
pub const MAX_FINDINGS_SEARCH_Q_CHARS: usize = 200;

fn cve_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^CVE-[0-9]{4}-[0-9]{4,}$").expect("valid CVE regex"))
}

pub fn is_valid_cve_id(s: &str) -> bool {
    cve_regex().is_match(s)
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateCaseRequest {
    pub title: String,
    pub priority: Priority,
}

impl CreateCaseRequest {
    pub fn validate(&self) -> Result<String, ApiError> {
        let title = self.title.trim();
        let len = title.chars().count();
        if len == 0 || len > MAX_TITLE_CHARS {
            return Err(ApiError::Unprocessable(format!(
                "title must be 1..={MAX_TITLE_CHARS} characters"
            )));
        }
        Ok(title.to_string())
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateCaseRequest {
    pub status: CaseStatus,
}

fn deserialize_explicit_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpdateAssigneeRequest {
    #[serde(deserialize_with = "deserialize_explicit_option")]
    pub assignee_id: Option<Uuid>,
    #[serde(deserialize_with = "deserialize_explicit_option")]
    pub expected_assignee_id: Option<Uuid>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CreateFindingRequest {
    pub source_label: String,
    pub observed_at: DateTime<Utc>,
    pub summary: String,
    pub source_reference: Option<String>,
    pub cve_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ValidatedFindingInput {
    pub source_label: String,
    pub observed_at: DateTime<Utc>,
    pub summary: String,
    pub source_reference: Option<String>,
    pub cve_id: Option<String>,
}

impl CreateFindingRequest {
    pub fn validate(&self) -> Result<ValidatedFindingInput, ApiError> {
        let source_label = self.source_label.trim();
        let label_len = source_label.chars().count();
        if label_len == 0 || label_len > MAX_SOURCE_LABEL_CHARS {
            return Err(ApiError::Unprocessable(format!(
                "source_label must be 1..={MAX_SOURCE_LABEL_CHARS} characters"
            )));
        }

        let summary = self.summary.trim();
        let summary_len = summary.chars().count();
        if summary_len == 0 || summary_len > MAX_TEXT_FIELD_CHARS {
            return Err(ApiError::Unprocessable(format!(
                "summary must be 1..={MAX_TEXT_FIELD_CHARS} characters"
            )));
        }

        let source_reference = match &self.source_reference {
            None => None,
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() {
                    None
                } else if t.chars().count() > MAX_SOURCE_REF_CHARS {
                    return Err(ApiError::Unprocessable(format!(
                        "source_reference must be at most {MAX_SOURCE_REF_CHARS} characters"
                    )));
                } else {
                    Some(t.to_string())
                }
            }
        };

        let cve_id = match &self.cve_id {
            None => None,
            Some(raw) => {
                let t = raw.trim();
                if t.is_empty() {
                    None
                } else if !is_valid_cve_id(t) {
                    return Err(ApiError::Unprocessable(
                        "cve_id must match ^CVE-[0-9]{4}-[0-9]{4,}$".to_string(),
                    ));
                } else {
                    Some(t.to_string())
                }
            }
        };

        Ok(ValidatedFindingInput {
            source_label: source_label.to_string(),
            observed_at: self.observed_at,
            summary: summary.to_string(),
            source_reference,
            cve_id,
        })
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct BulkIngestFindingsRequest {
    pub items: Vec<CreateFindingRequest>,
}

impl BulkIngestFindingsRequest {
    pub fn validate(&self) -> Result<Vec<ValidatedFindingInput>, ApiError> {
        if self.items.is_empty() || self.items.len() > MAX_BULK_INGEST_ITEMS {
            return Err(ApiError::Unprocessable(format!(
                "items must contain 1..={MAX_BULK_INGEST_ITEMS} findings"
            )));
        }
        let mut out = Vec::with_capacity(self.items.len());
        for item in &self.items {
            out.push(item.validate()?);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CitationInput {
    pub finding_id: Uuid,
    pub observation: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PublishHandoffRequest {
    pub request_id: Uuid,
    pub expected_revision: i32,
    pub recipient_id: Uuid,
    pub assessment: String,
    pub confidence_level: ConfidenceLevel,
    pub confidence_rationale: String,
    pub next_action: String,
    #[serde(default)]
    pub open_questions: Vec<String>,
    pub citations: Vec<CitationInput>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredHandoffPayload {
    pub assessment: String,
    pub confidence_level: ConfidenceLevel,
    pub confidence_rationale: String,
    pub next_action: String,
    pub open_questions: Vec<String>,
    pub citations: Vec<CitationInput>,
}

impl PublishHandoffRequest {
    pub fn validate(&self) -> Result<StoredHandoffPayload, ApiError> {
        if self.expected_revision < 0 {
            return Err(ApiError::Unprocessable(
                "expected_revision must be >= 0".to_string(),
            ));
        }

        let assessment = validate_bounded_text("assessment", &self.assessment)?;
        let confidence_rationale =
            validate_bounded_text("confidence_rationale", &self.confidence_rationale)?;
        let next_action = validate_bounded_text("next_action", &self.next_action)?;

        if self.open_questions.len() > MAX_OPEN_QUESTIONS {
            return Err(ApiError::Unprocessable(format!(
                "open_questions may contain at most {MAX_OPEN_QUESTIONS} items"
            )));
        }
        let mut open_questions = Vec::with_capacity(self.open_questions.len());
        for (i, q) in self.open_questions.iter().enumerate() {
            open_questions.push(validate_bounded_text(&format!("open_questions[{i}]"), q)?);
        }

        if self.citations.is_empty() || self.citations.len() > MAX_CITATIONS {
            return Err(ApiError::Unprocessable(format!(
                "citations must contain 1..={MAX_CITATIONS} items"
            )));
        }
        let mut seen = HashSet::with_capacity(self.citations.len());
        let mut citations = Vec::with_capacity(self.citations.len());
        for (i, c) in self.citations.iter().enumerate() {
            if !seen.insert(c.finding_id) {
                return Err(ApiError::Unprocessable(format!(
                    "duplicate finding_id in citations[{i}]"
                )));
            }
            let observation =
                validate_bounded_text(&format!("citations[{i}].observation"), &c.observation)?;
            citations.push(CitationInput {
                finding_id: c.finding_id,
                observation,
            });
        }

        Ok(StoredHandoffPayload {
            assessment,
            confidence_level: self.confidence_level,
            confidence_rationale,
            next_action,
            open_questions,
            citations,
        })
    }
}

fn validate_bounded_text(field: &str, raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    let len = trimmed.chars().count();
    if len == 0 || len > MAX_TEXT_FIELD_CHARS {
        return Err(ApiError::Unprocessable(format!(
            "{field} must be 1..={MAX_TEXT_FIELD_CHARS} characters"
        )));
    }
    Ok(trimmed.to_string())
}

/// Computes a deterministic canonical JSON SHA-256 digest (sorted object keys, preserved array order)
/// for idempotent handoff retry detection.
pub fn canonical_handoff_digest(
    expected_revision: i32,
    recipient_id: Uuid,
    payload: &StoredHandoffPayload,
) -> String {
    let citations: Vec<serde_json::Value> = payload
        .citations
        .iter()
        .map(|c| {
            let mut m = BTreeMap::new();
            m.insert("finding_id", serde_json::json!(c.finding_id.to_string()));
            m.insert("observation", serde_json::json!(c.observation));
            serde_json::to_value(m).expect("serializable citation")
        })
        .collect();

    let mut root: BTreeMap<&str, serde_json::Value> = BTreeMap::new();
    root.insert("assessment", serde_json::json!(payload.assessment));
    root.insert("citations", serde_json::Value::Array(citations));
    root.insert(
        "confidence_level",
        serde_json::json!(payload.confidence_level.as_str()),
    );
    root.insert(
        "confidence_rationale",
        serde_json::json!(payload.confidence_rationale),
    );
    root.insert("expected_revision", serde_json::json!(expected_revision));
    root.insert("next_action", serde_json::json!(payload.next_action));
    root.insert("open_questions", serde_json::json!(payload.open_questions));
    root.insert("recipient_id", serde_json::json!(recipient_id.to_string()));

    let canonical = serde_json::to_vec(&root).expect("canonical JSON serialization");
    let mut hasher = Sha256::new();
    hasher.update(&canonical);
    hex::encode(hasher.finalize())
}

#[derive(Debug, Serialize, Deserialize)]
struct CaseCursor {
    updated_at: DateTime<Utc>,
    id: Uuid,
}

pub fn encode_case_cursor(updated_at: DateTime<Utc>, id: Uuid) -> String {
    let bytes = serde_json::to_vec(&CaseCursor { updated_at, id }).expect("cursor serialize");
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_case_cursor(raw: &str) -> Result<(DateTime<Utc>, Uuid), ApiError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| ApiError::Unprocessable("invalid cursor".to_string()))?;
    let c: CaseCursor = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::Unprocessable("invalid cursor".to_string()))?;
    Ok((c.updated_at, c.id))
}

#[derive(Debug, Serialize, Deserialize)]
struct FindingCursor {
    observed_at: DateTime<Utc>,
    id: Uuid,
}

pub fn encode_finding_cursor(observed_at: DateTime<Utc>, id: Uuid) -> String {
    let bytes =
        serde_json::to_vec(&FindingCursor { observed_at, id }).expect("finding cursor serialize");
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn decode_finding_cursor(raw: &str) -> Result<(DateTime<Utc>, Uuid), ApiError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| ApiError::Unprocessable("invalid cursor".to_string()))?;
    let c: FindingCursor = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError::Unprocessable("invalid cursor".to_string()))?;
    Ok((c.observed_at, c.id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cve_id_regex_validation() {
        assert!(is_valid_cve_id("CVE-2024-6387"));
        assert!(is_valid_cve_id("CVE-2026-123456"));
        assert!(!is_valid_cve_id("cve-2024-6387"));
        assert!(!is_valid_cve_id("CVE-24-6387"));
        assert!(!is_valid_cve_id("CVE-2024-123"));
        assert!(!is_valid_cve_id("CVE-2024-6387; DROP TABLE cases"));
        // Non-ASCII Unicode digits must be rejected to match PostgreSQL [0-9]
        assert!(!is_valid_cve_id("CVE-٢٠٢٤-٦٣٨٧"));
        assert!(!is_valid_cve_id("CVE-２０２４-６３８７"));
    }

    #[test]
    fn update_assignee_requires_explicit_keys() {
        assert!(serde_json::from_str::<UpdateAssigneeRequest>("{}").is_err());
        assert!(serde_json::from_str::<UpdateAssigneeRequest>(r#"{"assignee_id": null}"#).is_err());
        assert!(
            serde_json::from_str::<UpdateAssigneeRequest>(r#"{"expected_assignee_id": null}"#)
                .is_err()
        );

        let both_null: UpdateAssigneeRequest =
            serde_json::from_str(r#"{"assignee_id": null, "expected_assignee_id": null}"#)
                .unwrap();
        assert_eq!(both_null.assignee_id, None);
        assert_eq!(both_null.expected_assignee_id, None);

        let id = Uuid::new_v4();
        let assigned: UpdateAssigneeRequest = serde_json::from_str(&format!(
            r#"{{"assignee_id": "{id}", "expected_assignee_id": null}}"#
        ))
        .unwrap();
        assert_eq!(assigned.assignee_id, Some(id));
        assert_eq!(assigned.expected_assignee_id, None);
    }

    #[test]
    fn finding_cursor_roundtrip() {
        let now = Utc::now();
        let id = Uuid::new_v4();
        let enc = encode_finding_cursor(now, id);
        let (dec_ts, dec_id) = decode_finding_cursor(&enc).unwrap();
        assert_eq!(dec_ts, now);
        assert_eq!(dec_id, id);
        assert!(decode_finding_cursor("not-valid-base64!!!").is_err());
    }

    #[test]
    fn finding_validation_enforces_caps_and_cve() {
        let req = CreateFindingRequest {
            source_label: "  EDR Alert  ".into(),
            observed_at: Utc::now(),
            summary: "Suspicious sshd crash".into(),
            source_reference: Some("  ".into()),
            cve_id: Some("CVE-2024-6387".into()),
        };
        let valid = req.validate().unwrap();
        assert_eq!(valid.source_label, "EDR Alert");
        assert_eq!(valid.source_reference, None);
        assert_eq!(valid.cve_id.as_deref(), Some("CVE-2024-6387"));

        let bad_cve = CreateFindingRequest {
            cve_id: Some("NOT-A-CVE".into()),
            ..req.clone()
        };
        assert!(bad_cve.validate().is_err());

        let too_long = CreateFindingRequest {
            summary: "x".repeat(MAX_TEXT_FIELD_CHARS + 1),
            ..req
        };
        assert!(too_long.validate().is_err());
    }

    #[test]
    fn handoff_validation_and_canonical_digest() {
        let f1 = Uuid::new_v4();
        let f2 = Uuid::new_v4();
        let recip = Uuid::new_v4();

        let req = PublishHandoffRequest {
            request_id: Uuid::new_v4(),
            expected_revision: 0,
            recipient_id: recip,
            assessment: "Likely phishing compromise".into(),
            confidence_level: ConfidenceLevel::Medium,
            confidence_rationale: "Three correlated events".into(),
            next_action: "Confirm sign-in legitimacy with user".into(),
            open_questions: vec!["Was mail delivered externally?".into()],
            citations: vec![
                CitationInput {
                    finding_id: f1,
                    observation: "Link clicked".into(),
                },
                CitationInput {
                    finding_id: f2,
                    observation: "Unusual sign-in".into(),
                },
            ],
        };
        let payload = req.validate().unwrap();
        let d1 = canonical_handoff_digest(0, recip, &payload);
        let d2 = canonical_handoff_digest(0, recip, &payload);
        assert_eq!(d1, d2);

        // Citation order IS preserved in digest
        let mut reordered = payload.clone();
        reordered.citations.reverse();
        assert_ne!(d1, canonical_handoff_digest(0, recip, &reordered));

        // Duplicate citation rejected
        let dup_req = PublishHandoffRequest {
            citations: vec![
                CitationInput {
                    finding_id: f1,
                    observation: "A".into(),
                },
                CitationInput {
                    finding_id: f1,
                    observation: "B".into(),
                },
            ],
            ..req
        };
        assert!(dup_req.validate().is_err());
    }

    #[test]
    fn case_cursor_roundtrip() {
        let now = Utc::now();
        let id = Uuid::new_v4();
        let enc = encode_case_cursor(now, id);
        let (dec_ts, dec_id) = decode_case_cursor(&enc).unwrap();
        assert_eq!(dec_ts, now);
        assert_eq!(dec_id, id);
        assert!(decode_case_cursor("not-valid-base64!!!").is_err());
    }
}
