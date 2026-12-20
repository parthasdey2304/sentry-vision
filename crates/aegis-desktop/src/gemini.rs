use serde_json::{json, Value};
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct GeminiTurn {
    pub is_user: bool,
    pub text: String,
}

#[derive(Debug, Clone)]
pub enum GeminiReply {
    Success(String),
    NoInternet(String),
    NoApiKey(String),
    ApiError(String),
}

/// Send a multi-turn conversation to the Google Gemini REST API (`generateContent`)
/// with live AegisRust system context injected into `systemInstruction`.
pub fn ask_gemini(
    api_key: &str,
    model: &str,
    system_context: &str,
    history: &[GeminiTurn],
) -> GeminiReply {
    let key = api_key.trim();
    if key.is_empty() {
        return GeminiReply::NoApiKey(
            "No Gemini API key configured yet. Paste your key in the Gemini API Key box above (or set the GEMINI_API_KEY environment variable) to chat with Gemini.".to_string(),
        );
    }

    let model_id = if model.trim().is_empty() {
        "gemini-2.5-flash"
    } else {
        model.trim()
    };

    let url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/{model_id}:generateContent?key={key}"
    );

    let contents: Vec<Value> = history
        .iter()
        .filter(|t| !t.text.trim().is_empty())
        .map(|t| {
            json!({
                "role": if t.is_user { "user" } else { "model" },
                "parts": [{ "text": t.text }]
            })
        })
        .collect();

    let body = json!({
        "systemInstruction": {
            "parts": [{
                "text": format!(
                    "You are AegisRust Security Assistant, a concise, helpful, defensive cybersecurity assistant inside the AegisRust native desktop antivirus app. Use the live system telemetry below when answering. Never provide offensive exploit instructions.\n\n{system_context}"
                )
            }]
        },
        "contents": contents,
        "generationConfig": {
            "temperature": 0.4,
            "maxOutputTokens": 600
        }
    });

    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(6))
        .timeout(Duration::from_secs(20))
        .build();

    match agent
        .post(&url)
        .set("Content-Type", "application/json")
        .send_json(body)
    {
        Ok(resp) => match resp.into_json::<Value>() {
            Ok(val) => {
                if let Some(text) = extract_gemini_text(&val) {
                    GeminiReply::Success(text)
                } else {
                    GeminiReply::ApiError(
                        "Gemini returned an empty response. Please try rephrasing your question."
                            .to_string(),
                    )
                }
            }
            Err(e) => GeminiReply::ApiError(format!("Failed to parse Gemini response: {e}")),
        },
        Err(ureq::Error::Transport(t)) => {
            let msg = t.to_string();
            let lower = msg.to_ascii_lowercase();
            let offline_hint = lower.contains("dns")
                || lower.contains("failed to lookup")
                || lower.contains("no such host")
                || lower.contains("network is unreachable")
                || lower.contains("connection refused")
                || lower.contains("timed out")
                || lower.contains("connection reset")
                || lower.contains("io");
            if offline_hint {
                GeminiReply::NoInternet(
                    "No internet connection detected — cannot reach the Gemini AI service right now. Please connect to Wi-Fi or Ethernet and try again. (Tip: offline quick buttons above still inspect your local sockets, startup items, and cleaner data.)".to_string(),
                )
            } else {
                GeminiReply::NoInternet(format!(
                    "Unable to connect to Gemini AI (check your internet connection or firewall): {msg}"
                ))
            }
        }
        Err(ureq::Error::Status(code, resp)) => {
            let detail = resp.into_string().unwrap_or_default();
            if code == 400 || code == 403 {
                GeminiReply::ApiError(format!(
                    "Gemini API rejected the request (HTTP {code}). Check that your API key and model name ('{model_id}') are valid."
                ))
            } else {
                GeminiReply::ApiError(format!(
                    "Gemini API error (HTTP {code}): {}",
                    detail.chars().take(240).collect::<String>()
                ))
            }
        }
    }
}

fn extract_gemini_text(val: &Value) -> Option<String> {
    let parts = val
        .get("candidates")?
        .get(0)?
        .get("content")?
        .get("parts")?
        .as_array()?;
    let mut out = String::new();
    for p in parts {
        if let Some(t) = p.get("text").and_then(|v| v.as_str()) {
            out.push_str(t);
        }
    }
    if out.trim().is_empty() {
        None
    } else {
        Some(out.trim().to_string())
    }
}
