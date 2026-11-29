use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::time::Duration;

pub const PROMPT_VERSION: &str = "nextsocops-slm-v1";

pub const SYSTEM_PROMPT_M1: &str = r#"You are a SOC vulnerability applicability extractor. Read the labeled local finding snippets (F1, F2, ...) and external advisory snippets (V1, V2, ...). Output a single raw JSON object with exactly three keys:
- "applicability": one of "affected", "unaffected", or "unknown"
- "evidence_ids": array of snippet IDs from the input that justify the decision
- "missing": array of short strings naming missing LOCAL asset/version/OS/configuration facts (use [] when local facts suffice or when "unknown" is caused by conflicting, unrelated, or criteria-less external advisories)

Rules:
- Cite only snippet IDs present in the input.
- A KEV listing or active exploitation note never overrides a missing local installed version or configuration fact; return "unknown" with the missing local fact.
- Official Linux distro security advisories (USN, RHSA, DSA) for the host's OS release take precedence over generic upstream semver ranges.
- Output JSON only."#;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Applicability {
    Affected,
    Unaffected,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroundedItem {
    pub text: String,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}

/// Unified validated draft produced by either the Milestone 1 3-key SLM
/// or the Phase 4 expanded-schema SLM.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SlmDraft {
    pub applicability: Applicability,
    pub evidence_ids: Vec<String>,
    #[serde(default)]
    pub missing: Vec<String>,
    #[serde(default)]
    pub observations: Vec<GroundedItem>,
    #[serde(default)]
    pub hypotheses: Vec<GroundedItem>,
    #[serde(default)]
    pub unknowns: Vec<String>,
    #[serde(default)]
    pub suggested_verification_actions: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct ChatCompletionResponse {
    choices: Vec<ChatChoice>,
}

#[derive(Debug, Deserialize)]
struct ChatChoice {
    message: ChatMessage,
}

#[derive(Debug, Deserialize)]
struct ChatMessage {
    content: String,
}

pub async fn run_slm_draft(
    http: &reqwest::Client,
    base_url: &str,
    model: &str,
    api_key: Option<&str>,
    bundle_text: &str,
    allowed_ids: &HashSet<String>,
    timeout: Duration,
) -> Result<SlmDraft, String> {
    let url = format!("{}/chat/completions", base_url.trim_end_matches('/'));
    let payload = json!({
        "model": model,
        "temperature": 0.0,
        "max_tokens": 768,
        "chat_template_kwargs": { "enable_thinking": false },
        "messages": [
            { "role": "system", "content": SYSTEM_PROMPT_M1 },
            { "role": "user", "content": bundle_text }
        ]
    });

    let mut req = http.post(&url).timeout(timeout).json(&payload);
    if let Some(key) = api_key {
        req = req.bearer_auth(key);
    }

    let resp = req
        .send()
        .await
        .map_err(|e| format!("slm_network_error: {e}"))?;

    if !resp.status().is_success() {
        return Err(format!("slm_http_{}", resp.status().as_u16()));
    }

    let body: ChatCompletionResponse = resp
        .json()
        .await
        .map_err(|e| format!("slm_parse_error: {e}"))?;
    let raw = body
        .choices
        .first()
        .map(|c| c.message.content.as_str())
        .ok_or_else(|| "slm_empty_choices".to_string())?;

    parse_and_validate_slm_output(raw, allowed_ids)
}

/// Strictly parses raw JSON from the SLM (rejecting markdown code fences or prose)
/// and verifies that every cited evidence ID exists in the supplied bundle.
pub fn parse_and_validate_slm_output(
    raw: &str,
    allowed_ids: &HashSet<String>,
) -> Result<SlmDraft, String> {
    let trimmed = raw.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err("slm_output_not_raw_json_object".to_string());
    }

    let draft: SlmDraft =
        serde_json::from_str(trimmed).map_err(|e| format!("slm_invalid_schema: {e}"))?;

    for id in &draft.evidence_ids {
        if !allowed_ids.contains(id) {
            return Err(format!("slm_invented_evidence_id: {id}"));
        }
    }
    for obs in &draft.observations {
        for id in &obs.evidence_ids {
            if !allowed_ids.contains(id) {
                return Err(format!("slm_invented_observation_id: {id}"));
            }
        }
    }
    for hyp in &draft.hypotheses {
        for id in &hyp.evidence_ids {
            if !allowed_ids.contains(id) {
                return Err(format!("slm_invented_hypothesis_id: {id}"));
            }
        }
    }

    Ok(draft)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed() -> HashSet<String> {
        ["F1", "V1", "V2"].into_iter().map(String::from).collect()
    }

    #[test]
    fn validates_m1_3_key_and_expanded_slm_json() {
        let m1 = r#"{"applicability":"unknown","evidence_ids":["F1","V1"],"missing":["installed version"]}"#;
        let parsed = parse_and_validate_slm_output(m1, &allowed()).unwrap();
        assert_eq!(parsed.applicability, Applicability::Unknown);
        assert_eq!(parsed.evidence_ids, vec!["F1", "V1"]);
        assert_eq!(parsed.missing, vec!["installed version"]);

        let expanded = r#"{
            "applicability":"affected",
            "evidence_ids":["F1","V1"],
            "missing":[],
            "observations":[{"text":"Host runs 9.6p1","evidence_ids":["F1"]}],
            "hypotheses":[{"text":"Vulnerable to regreSSHion","evidence_ids":["F1","V1"]}],
            "unknowns":[],
            "suggested_verification_actions":["Verify sshd LoginGraceTime"]
        }"#;
        let parsed2 = parse_and_validate_slm_output(expanded, &allowed()).unwrap();
        assert_eq!(parsed2.applicability, Applicability::Affected);
        assert_eq!(parsed2.observations.len(), 1);
    }

    #[test]
    fn rejects_invented_ids_and_code_fences() {
        let invented = r#"{"applicability":"affected","evidence_ids":["F1","V99"],"missing":[]}"#;
        assert!(parse_and_validate_slm_output(invented, &allowed())
            .unwrap_err()
            .contains("slm_invented_evidence_id"));

        let fenced = "```json\n{\"applicability\":\"affected\",\"evidence_ids\":[\"F1\"],\"missing\":[]}\n```";
        assert!(parse_and_validate_slm_output(fenced, &allowed()).is_err());
    }
}
