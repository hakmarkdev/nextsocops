use crate::providers::distil::{Applicability, SlmDraft};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::time::Duration;

const GEMINI_API_BASE: &str = "https://generativelanguage.googleapis.com/v1beta/models";
const DECISION_MODEL: &str = "gemini-2.5-flash";
const NEON_MODEL: &str = "gemini-4-neon";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewRecommendation {
    ShowDraft,
    RequestDeeperReview,
    InsufficientEvidence,
}

impl ReviewRecommendation {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReviewRecommendation::ShowDraft => "show_draft",
            ReviewRecommendation::RequestDeeperReview => "request_deeper_review",
            ReviewRecommendation::InsufficientEvidence => "insufficient_evidence",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CritiqueClaim {
    pub claim_id: String,
    pub status: String,
    #[serde(default)]
    pub supporting_evidence_ids: Vec<String>,
    #[serde(default)]
    pub conflicting_evidence_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NeonCritique {
    #[serde(default)]
    pub claims: Vec<CritiqueClaim>,
    #[serde(default)]
    pub gaps: Vec<String>,
    #[serde(default)]
    pub suggested_corrections: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct GeminiResponse {
    #[serde(default)]
    candidates: Vec<GeminiCandidate>,
}

#[derive(Debug, Deserialize)]
struct GeminiCandidate {
    content: Option<GeminiContent>,
}

#[derive(Debug, Deserialize)]
struct GeminiContent {
    #[serde(default)]
    parts: Vec<GeminiPart>,
}

#[derive(Debug, Deserialize)]
struct GeminiPart {
    text: Option<String>,
}

/// Deterministic hard escalation rules that always override a softer model recommendation.
pub fn apply_hard_escalation_rules(
    model_rec: ReviewRecommendation,
    draft: &SlmDraft,
    has_source_conflict: bool,
    analyst_requested_deeper_review: bool,
) -> ReviewRecommendation {
    if analyst_requested_deeper_review || has_source_conflict {
        return ReviewRecommendation::RequestDeeperReview;
    }
    if draft.applicability == Applicability::Unknown && !draft.missing.is_empty() {
        return ReviewRecommendation::InsufficientEvidence;
    }
    model_rec
}

/// Calls Gemini Decision 1 (with deterministic fallback if key is unset or call fails).
pub async fn route_decision(
    http: &reqwest::Client,
    api_key: Option<&str>,
    bundle_text: &str,
    draft: &SlmDraft,
    has_source_conflict: bool,
    analyst_requested_deeper_review: bool,
    timeout: Duration,
) -> (ReviewRecommendation, &'static str) {
    let Some(key) = api_key else {
        let rec = apply_hard_escalation_rules(
            ReviewRecommendation::ShowDraft,
            draft,
            has_source_conflict,
            analyst_requested_deeper_review,
        );
        return (rec, "rules_fallback_no_key");
    };

    let prompt = format!(
        "You are a SOC triage router. Given the sanitized bundle and SLM draft JSON below, output raw JSON with a single key \"recommendation\" set to one of \"show_draft\", \"request_deeper_review\", or \"insufficient_evidence\".\n\nBUNDLE:\n{bundle_text}\n\nDRAFT:\n{}",
        serde_json::to_string(draft).unwrap_or_default()
    );

    match call_gemini_json(http, key, DECISION_MODEL, &prompt, timeout).await {
        Ok(raw) => {
            #[derive(Deserialize)]
            struct RecBody {
                recommendation: ReviewRecommendation,
            }
            if let Ok(parsed) = serde_json::from_str::<RecBody>(raw.trim()) {
                let final_rec = apply_hard_escalation_rules(
                    parsed.recommendation,
                    draft,
                    has_source_conflict,
                    analyst_requested_deeper_review,
                );
                return (final_rec, "ok");
            }
            let rec = apply_hard_escalation_rules(
                ReviewRecommendation::RequestDeeperReview,
                draft,
                has_source_conflict,
                analyst_requested_deeper_review,
            );
            (rec, "parse_fallback")
        }
        Err(err) => {
            tracing::warn!(error = %err, "gemini decision routing failed; falling back to rules");
            let rec = apply_hard_escalation_rules(
                ReviewRecommendation::RequestDeeperReview,
                draft,
                has_source_conflict,
                analyst_requested_deeper_review,
            );
            (rec, "error_fallback")
        }
    }
}

/// Calls Gemini 4 Neon for escalated draft critique when `ENABLE_NEON=true`.
/// Validates every returned evidence ID against `allowed_ids`.
pub async fn run_neon_critique(
    http: &reqwest::Client,
    api_key: Option<&str>,
    enable_neon: bool,
    bundle_text: &str,
    draft: &SlmDraft,
    allowed_ids: &HashSet<String>,
    timeout: Duration,
) -> Result<NeonCritique, String> {
    if !enable_neon {
        return Err("neon_disabled".to_string());
    }
    let key = api_key.ok_or_else(|| "neon_missing_api_key".to_string())?;

    let prompt = format!(
        "You are a senior SOC reviewer critiquing an automated vulnerability draft. Cite ONLY evidence IDs present in the bundle. Output raw JSON matching {{\"claims\":[{{\"claim_id\":\"C1\",\"status\":\"supported|conflicted|unsupported\",\"supporting_evidence_ids\":[],\"conflicting_evidence_ids\":[]}}],\"gaps\":[],\"suggested_corrections\":[]}}.\n\nBUNDLE:\n{bundle_text}\n\nDRAFT:\n{}",
        serde_json::to_string(draft).unwrap_or_default()
    );

    let raw = call_gemini_json(http, key, NEON_MODEL, &prompt, timeout).await?;
    parse_and_validate_critique(&raw, allowed_ids)
}

pub fn parse_and_validate_critique(
    raw: &str,
    allowed_ids: &HashSet<String>,
) -> Result<NeonCritique, String> {
    let trimmed = raw.trim();
    let critique: NeonCritique =
        serde_json::from_str(trimmed).map_err(|e| format!("neon_invalid_schema: {e}"))?;

    for c in &critique.claims {
        for id in c
            .supporting_evidence_ids
            .iter()
            .chain(c.conflicting_evidence_ids.iter())
        {
            if !allowed_ids.contains(id) {
                return Err(format!("neon_invented_evidence_id: {id}"));
            }
        }
    }
    Ok(critique)
}

async fn call_gemini_json(
    http: &reqwest::Client,
    api_key: &str,
    model: &str,
    prompt: &str,
    timeout: Duration,
) -> Result<String, String> {
    let url = format!("{GEMINI_API_BASE}/{model}:generateContent?key={api_key}");
    let body = json!({
        "contents": [{ "role": "user", "parts": [{ "text": prompt }] }],
        "generationConfig": {
            "temperature": 0.0,
            "responseMimeType": "application/json"
        }
    });

    let resp = http
        .post(&url)
        .timeout(timeout)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("gemini_network_error: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("gemini_http_{}", resp.status().as_u16()));
    }

    let parsed: GeminiResponse = resp
        .json()
        .await
        .map_err(|e| format!("gemini_parse_error: {e}"))?;

    parsed
        .candidates
        .first()
        .and_then(|c| c.content.as_ref())
        .and_then(|c| c.parts.first())
        .and_then(|p| p.text.clone())
        .ok_or_else(|| "gemini_empty_response".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_draft(app: Applicability, missing: Vec<&str>) -> SlmDraft {
        SlmDraft {
            applicability: app,
            evidence_ids: vec!["F1".into(), "V1".into()],
            missing: missing.into_iter().map(String::from).collect(),
            observations: vec![],
            hypotheses: vec![],
            unknowns: vec![],
            suggested_verification_actions: vec![],
        }
    }

    #[test]
    fn hard_escalation_rules_override_show_draft() {
        let d = sample_draft(Applicability::Affected, vec![]);
        assert_eq!(
            apply_hard_escalation_rules(ReviewRecommendation::ShowDraft, &d, true, false),
            ReviewRecommendation::RequestDeeperReview
        );
        assert_eq!(
            apply_hard_escalation_rules(ReviewRecommendation::ShowDraft, &d, false, true),
            ReviewRecommendation::RequestDeeperReview
        );

        let missing_draft = sample_draft(Applicability::Unknown, vec!["installed version"]);
        assert_eq!(
            apply_hard_escalation_rules(
                ReviewRecommendation::ShowDraft,
                &missing_draft,
                false,
                false
            ),
            ReviewRecommendation::InsufficientEvidence
        );
    }

    #[test]
    fn critique_validation_rejects_invented_ids() {
        let allowed: HashSet<String> = ["F1", "V1"].into_iter().map(String::from).collect();
        let valid = r#"{"claims":[{"claim_id":"C1","status":"supported","supporting_evidence_ids":["F1","V1"],"conflicting_evidence_ids":[]}],"gaps":[],"suggested_corrections":[]}"#;
        assert!(parse_and_validate_critique(valid, &allowed).is_ok());

        let bad = r#"{"claims":[{"claim_id":"C1","status":"conflicted","supporting_evidence_ids":["F1"],"conflicting_evidence_ids":["V99"]}],"gaps":[],"suggested_corrections":[]}"#;
        assert!(parse_and_validate_critique(bad, &allowed)
            .unwrap_err()
            .contains("neon_invented_evidence_id"));
    }

    #[tokio::test]
    async fn neon_disabled_returns_clean_error() {
        let http = reqwest::Client::new();
        let d = sample_draft(Applicability::Affected, vec![]);
        let allowed: HashSet<String> = ["F1", "V1"].into_iter().map(String::from).collect();
        let err = run_neon_critique(
            &http,
            Some("fake-key"),
            false,
            "bundle",
            &d,
            &allowed,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert_eq!(err, "neon_disabled");
    }
}
