//! Factory conversation history (`~/.factory/sessions/**/*.jsonl`).
//!
//! Each line is a typed JSONL record. `session_start` carries the session
//! identity and workspace, `message` rows carry user/assistant turns. Entries
//! marked `visibility == "hidden"`, lifecycle hooks (`hookEventName`), and
//! empty text are not conversation content.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

use serde_json::{Value, json};

use super::session_metadata::session_from_messages;
use crate::domain::conversation::source_catalog::HistoryAdapter;

/// Bounds the materialized transcript tail per session, mirroring the Devin
/// store cap so browse pages stay small.
const FACTORY_MAX_MESSAGES_PER_SESSION: usize = 500;

pub(crate) fn parse_factory_session_jsonl(
    path: &Path,
    source_kind: &str,
    metadata: &fs::Metadata,
) -> Option<Value> {
    let file = fs::File::open(path).ok()?;
    let reader = BufReader::new(file);
    let mut session_id: Option<String> = None;
    let mut title: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut messages: Vec<Value> = Vec::new();
    let mut first_timestamp: Option<String> = None;
    let mut last_timestamp: Option<String> = None;
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(record) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        match record.get("type").and_then(Value::as_str) {
            Some("session_start") => {
                if session_id.is_none() {
                    session_id = record.get("id").and_then(Value::as_str).map(str::to_owned);
                }
                if title.is_none() {
                    title = record
                        .get("title")
                        .and_then(Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                        .map(str::to_owned);
                }
                if cwd.is_none() {
                    cwd = record
                        .get("cwd")
                        .and_then(Value::as_str)
                        .filter(|value| !value.trim().is_empty())
                        .map(str::to_owned);
                }
            }
            Some("message") => {
                if record.get("hookEventName").is_some() {
                    continue;
                }
                let Some(message) = record.get("message") else {
                    continue;
                };
                if message.get("visibility").and_then(Value::as_str) == Some("hidden") {
                    continue;
                }
                let role = message
                    .get("role")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                if !matches!(role, "user" | "assistant") {
                    continue;
                }
                let text = extract_text(message.get("content"));
                if text.trim().is_empty() {
                    continue;
                }
                let mut entry = json!({
                    "role": role,
                    "text": text,
                });
                if let Some(timestamp) = record.get("timestamp").and_then(Value::as_str) {
                    if first_timestamp.is_none() {
                        first_timestamp = Some(timestamp.to_owned());
                    }
                    last_timestamp = Some(timestamp.to_owned());
                    entry["createdAt"] = json!(timestamp);
                }
                if let Some(id) = record.get("id").and_then(Value::as_str) {
                    entry["id"] = json!(id);
                } else {
                    entry["id"] = json!(format!("factory-message-{}", messages.len()));
                }
                messages.push(entry);
            }
            _ => {}
        }
    }
    if messages.len() > FACTORY_MAX_MESSAGES_PER_SESSION {
        messages = messages.split_off(messages.len() - FACTORY_MAX_MESSAGES_PER_SESSION);
    }
    if messages.is_empty() {
        return None;
    }
    let session_id = session_id.unwrap_or_else(|| {
        path.file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or("factory-session")
            .to_owned()
    });
    let mut record = session_from_messages(
        HistoryAdapter::Factory,
        path,
        metadata,
        source_kind,
        session_id,
        messages,
    );
    if let Some(title) = title {
        record["title"] = json!(title);
    }
    if let Some(cwd) = cwd {
        record["cwd"] = json!(cwd);
    }
    if let Some(created) = first_timestamp {
        record["createdAt"] = json!(created);
    }
    if let Some(updated) = last_timestamp {
        record["updatedAt"] = json!(updated);
    }
    Some(record)
}

fn extract_text(content: Option<&Value>) -> String {
    match content {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Array(blocks)) => blocks
            .iter()
            .filter_map(|block| {
                if block.get("type").and_then(Value::as_str) == Some("text") {
                    block.get("text").and_then(Value::as_str).map(str::to_owned)
                } else {
                    block.as_str().map(str::to_owned)
                }
            })
            .collect::<Vec<_>>()
            .join("\n"),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_factory_jsonl_filtering_hidden_hooks_and_empty_turns() {
        let dir =
            std::env::temp_dir().join(format!("licoup-factory-hist-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.jsonl");
        let lines = [
            json!({"type": "session_start", "id": "uuid-1", "title": "Factory chat", "cwd": "/work/app"}).to_string(),
            json!({"type": "message", "id": "m1", "timestamp": "2025-01-10T12:00:00Z", "message": {"role": "user", "content": "build it"}}).to_string(),
            json!({"type": "message", "id": "m2", "timestamp": "2025-01-10T12:01:00Z", "message": {"role": "assistant", "content": [{"type": "text", "text": "done"}]}}).to_string(),
            json!({"type": "message", "id": "m3", "timestamp": "2025-01-10T12:02:00Z", "message": {"role": "user", "content": "secret", "visibility": "hidden"}}).to_string(),
            json!({"type": "message", "id": "m4", "hookEventName": "pre-hook", "message": {"role": "user", "content": "hook noise"}}).to_string(),
            json!({"type": "message", "id": "m5", "message": {"role": "assistant", "content": ""}}).to_string(),
        ];
        fs::write(&path, lines.join("\n")).unwrap();
        let metadata = fs::metadata(&path).unwrap();
        let session =
            parse_factory_session_jsonl(&path, "factory-session-store", &metadata).unwrap();
        assert_eq!(session["nativeSessionId"], json!("uuid-1"));
        assert_eq!(session["title"], json!("Factory chat"));
        assert_eq!(session["cwd"], json!("/work/app"));
        let messages = session["messages"].as_array().unwrap();
        assert_eq!(messages.len(), 2);
        assert_eq!(messages[0]["text"], json!("build it"));
        assert_eq!(messages[1]["text"], json!("done"));
        assert_eq!(session["createdAt"], json!("2025-01-10T12:00:00Z"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn empty_transcripts_yield_no_session() {
        let dir =
            std::env::temp_dir().join(format!("licoup-factory-hist-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("session.jsonl");
        fs::write(
            &path,
            json!({"type": "session_start", "id": "x"}).to_string(),
        )
        .unwrap();
        let metadata = fs::metadata(&path).unwrap();
        assert!(parse_factory_session_jsonl(&path, "factory-session-store", &metadata).is_none());
        fs::remove_dir_all(&dir).unwrap();
    }
}
