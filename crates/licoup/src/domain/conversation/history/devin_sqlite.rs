//! Devin CLI conversation history (`~/.local/share/devin/cli/sessions.db`).
//!
//! The real store can reach tens of gigabytes with millions of message rows,
//! so every read goes through the dedicated indexes: sessions are listed by
//! `idx_sessions_activity` (`last_activity_at DESC`) and bounded, messages are
//! fetched per session through `idx_message_nodes_session`. The file is never
//! hashed or scanned end to end.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use super::HistoryScanConfig;
use super::cursor_openagent::open_read_only_connection;
use super::session_metadata::session_from_messages;
use crate::domain::conversation::source_catalog::HistoryAdapter;

const DEVIN_SESSION_LIST_LIMIT: i64 = 10;
/// Bounds the materialized transcript tail per session so a browse page never
/// ships tens of thousands of messages across the process boundary.
const DEVIN_MAX_MESSAGES_PER_SESSION: usize = 200;
/// Browse pages render a newest-message preview; the full transcript is
/// materialized only when one exact session is opened.
const DEVIN_BROWSE_PREVIEW_MESSAGES: usize = 6;

pub(crate) fn parse_devin_sessions_db(
    path: &Path,
    source_kind: &str,
    metadata: &fs::Metadata,
    scan_config: &HistoryScanConfig,
) -> Vec<Value> {
    let Some(connection) = open_read_only_connection(path) else {
        return Vec::new();
    };
    let _ = connection.busy_timeout(Duration::from_millis(1000));
    let exact = scan_config.single_session_id().is_some();
    let sessions = if let Some(session_id) = scan_config.single_session_id() {
        query_sessions(&connection, Some(session_id), 1)
    } else if let Some(scope) = scan_config.shared_store_session_scope() {
        scope
            .iter()
            .flat_map(|session_id| query_sessions(&connection, Some(session_id), 1))
            .collect()
    } else {
        query_sessions(&connection, None, DEVIN_SESSION_LIST_LIMIT)
    };
    let cap = if exact {
        DEVIN_MAX_MESSAGES_PER_SESSION
    } else {
        DEVIN_BROWSE_PREVIEW_MESSAGES
    };
    sessions
        .into_iter()
        .filter_map(|row| session_record(path, source_kind, metadata, &connection, row, cap))
        .collect()
}

struct DevinSessionRow {
    id: String,
    working_directory: Option<String>,
    model: Option<String>,
    created_at: Option<i64>,
    last_activity_at: Option<i64>,
    title: Option<String>,
    main_chain_id: Option<i64>,
}

fn query_sessions(
    connection: &rusqlite::Connection,
    exact_id: Option<&str>,
    limit: i64,
) -> Vec<DevinSessionRow> {
    let map_row = |row: &rusqlite::Row<'_>| -> rusqlite::Result<DevinSessionRow> {
        Ok(DevinSessionRow {
            id: row.get(0)?,
            working_directory: row.get(1)?,
            model: row.get(2)?,
            created_at: row.get(3)?,
            last_activity_at: row.get(4)?,
            title: row.get(5)?,
            main_chain_id: row.get(6)?,
        })
    };
    if let Some(session_id) = exact_id {
        let mut statement = match connection.prepare(
            "SELECT id, working_directory, model, created_at, last_activity_at, title, main_chain_id \
             FROM sessions WHERE id = ?1 AND hidden = 0 LIMIT 1",
        ) {
            Ok(statement) => statement,
            Err(_) => return Vec::new(),
        };
        return statement
            .query_map([session_id], map_row)
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default();
    }
    let mut statement = match connection.prepare(
        "SELECT id, working_directory, model, created_at, last_activity_at, title, main_chain_id \
         FROM sessions WHERE hidden = 0 ORDER BY last_activity_at DESC LIMIT ?1",
    ) {
        Ok(statement) => statement,
        Err(_) => return Vec::new(),
    };
    statement
        .query_map([limit], map_row)
        .map(|rows| rows.flatten().collect())
        .unwrap_or_default()
}

struct DevinNodeRow {
    node_id: i64,
    parent_node_id: Option<i64>,
    chat_message: String,
    created_at: Option<i64>,
}

fn session_record(
    path: &Path,
    source_kind: &str,
    metadata: &fs::Metadata,
    connection: &rusqlite::Connection,
    session: DevinSessionRow,
    cap: usize,
) -> Option<Value> {
    let mut statement = connection
        .prepare(
            "SELECT node_id, parent_node_id, chat_message, created_at FROM message_nodes \
             WHERE session_id = ?1 ORDER BY node_id ASC",
        )
        .ok()?;
    let nodes: Vec<DevinNodeRow> = statement
        .query_map([&session.id], |row| {
            Ok(DevinNodeRow {
                node_id: row.get(0)?,
                parent_node_id: row.get(1)?,
                chat_message: row.get(2)?,
                created_at: row.get(3)?,
            })
        })
        .ok()?
        .flatten()
        .collect();
    if nodes.is_empty() {
        return None;
    }
    let ordered = order_main_chain(&nodes, session.main_chain_id);
    let mut messages = Vec::new();
    for node in ordered {
        let Ok(chat) = serde_json::from_str::<Value>(&node.chat_message) else {
            continue;
        };
        let role = chat.get("role").and_then(Value::as_str).unwrap_or_default();
        if !matches!(role, "user" | "assistant") {
            continue;
        }
        let text = extract_text(chat.get("content"));
        if text.trim().is_empty() {
            continue;
        }
        let mut message = json!({
            "role": role,
            "text": text,
        });
        if let Some(created_at) = node.created_at {
            message["createdAt"] = json!(unix_to_rfc3339(created_at));
        }
        if let Some(message_id) = chat.get("message_id").and_then(Value::as_str) {
            message["id"] = json!(message_id);
        } else {
            message["id"] = json!(format!("devin-node-{}", node.node_id));
        }
        messages.push(message);
    }
    if messages.len() > cap {
        messages = messages.split_off(messages.len() - cap);
    }
    if messages.is_empty() {
        return None;
    }
    let mut record = session_from_messages(
        HistoryAdapter::Devin,
        path,
        metadata,
        source_kind,
        session.id.clone(),
        messages,
    );
    if let Some(title) = session.title.filter(|title| !title.trim().is_empty()) {
        record["title"] = json!(title);
    }
    if let Some(cwd) = session
        .working_directory
        .filter(|cwd| !cwd.trim().is_empty())
    {
        record["cwd"] = json!(cwd);
    }
    if let Some(model) = session.model.filter(|model| !model.trim().is_empty()) {
        record["model"] = json!(model);
    }
    if let Some(created_at) = session.created_at {
        record["createdAt"] = json!(unix_to_rfc3339(created_at));
    }
    if let Some(updated) = session.last_activity_at {
        record["updatedAt"] = json!(unix_to_rfc3339(updated));
    }
    Some(record)
}

/// Reconstructs the active branch by walking `parent_node_id` links from the
/// recorded chain head back to the root. Falls back to ascending `node_id`
/// order when no head is recorded or the chain is broken.
fn order_main_chain<'a>(
    nodes: &'a [DevinNodeRow],
    main_chain_id: Option<i64>,
) -> Vec<&'a DevinNodeRow> {
    let fallback = |nodes: &'a [DevinNodeRow]| nodes.iter().collect::<Vec<_>>();
    let Some(head) = main_chain_id else {
        return fallback(nodes);
    };
    let by_id: std::collections::HashMap<i64, &DevinNodeRow> =
        nodes.iter().map(|node| (node.node_id, node)).collect();
    let mut chain = Vec::new();
    let mut visited = HashSet::new();
    let mut current = Some(head);
    while let Some(node_id) = current {
        if !visited.insert(node_id) {
            break;
        }
        let Some(node) = by_id.get(&node_id) else {
            break;
        };
        chain.push(*node);
        current = node.parent_node_id;
    }
    if chain.is_empty() {
        return fallback(nodes);
    }
    chain.reverse();
    chain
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

pub(crate) fn unix_to_rfc3339(epoch: i64) -> String {
    // Devin stores seconds; tolerate millisecond payloads defensively.
    let seconds = if epoch.abs() > 10_000_000_000 {
        epoch / 1000
    } else {
        epoch
    };
    let Some(time) = time::OffsetDateTime::from_unix_timestamp(seconds).ok() else {
        return String::new();
    };
    time.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::conversation::parameters::param_bool;
    use serde_json::json;

    fn scan_config(params: Value) -> HistoryScanConfig {
        HistoryScanConfig::from_params(&params)
    }

    fn build_db(dir: &Path) -> std::path::PathBuf {
        let db = dir.join("sessions.db");
        rusqlite::Connection::open(&db)
            .unwrap()
            .execute_batch(
                "CREATE TABLE sessions(id TEXT PRIMARY KEY, working_directory TEXT, backend_type TEXT, model TEXT, agent_mode TEXT, created_at INTEGER, last_activity_at INTEGER, title TEXT, main_chain_id INTEGER, hidden INTEGER);
                 CREATE TABLE message_nodes(row_id INTEGER PRIMARY KEY, session_id TEXT, node_id INTEGER, parent_node_id INTEGER, chat_message TEXT, created_at INTEGER);",
            )
            .unwrap();
        db
    }

    fn insert_node(
        connection: &rusqlite::Connection,
        session: &str,
        node_id: i64,
        parent: Option<i64>,
        chat: Value,
    ) {
        connection
            .execute(
                "INSERT INTO message_nodes(session_id, node_id, parent_node_id, chat_message, created_at) VALUES(?1, ?2, ?3, ?4, 1796726953)",
                rusqlite::params![session, node_id, parent, chat.to_string()],
            )
            .unwrap();
    }

    #[test]
    fn parses_sessions_with_main_chain_and_role_filtering() {
        let dir = std::env::temp_dir().join(format!("licoup-devin-hist-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db = build_db(&dir);
        let connection = rusqlite::Connection::open(&db).unwrap();
        connection
            .execute(
                "INSERT INTO sessions(id, working_directory, model, created_at, last_activity_at, title, main_chain_id, hidden) VALUES('sess-1', '/work/repo', 'swe-2-1', 1796726000, 1796726953, 'Fix the bug', 3, 0)",
                [],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO sessions(id, working_directory, model, created_at, last_activity_at, title, main_chain_id, hidden) VALUES('hidden-sess', '/x', 'swe-2', 1, 9999999999, 'Hidden', NULL, 1)",
                [],
            )
            .unwrap();
        insert_node(
            &connection,
            "sess-1",
            1,
            None,
            json!({"role": "user", "content": "hello devin"}),
        );
        insert_node(
            &connection,
            "sess-1",
            2,
            Some(1),
            json!({"role": "system", "content": "noise"}),
        );
        insert_node(
            &connection,
            "sess-1",
            3,
            Some(2),
            json!({"role": "assistant", "content": [{"type": "text", "text": "working on it"}]}),
        );
        insert_node(
            &connection,
            "sess-1",
            4,
            Some(1),
            json!({"role": "assistant", "content": "abandoned branch"}),
        );
        insert_node(
            &connection,
            "hidden-sess",
            1,
            None,
            json!({"role": "user", "content": "hidden message"}),
        );
        drop(connection);

        let metadata = fs::metadata(&db).unwrap();
        let sessions = parse_devin_sessions_db(
            &db,
            "devin-cli-sessions",
            &metadata,
            &scan_config(json!({})),
        );
        assert_eq!(sessions.len(), 1, "hidden sessions stay excluded");
        let session = &sessions[0];
        assert_eq!(session["nativeSessionId"], json!("sess-1"));
        assert_eq!(session["title"], json!("Fix the bug"));
        assert_eq!(session["cwd"], json!("/work/repo"));
        assert_eq!(session["model"], json!("swe-2-1"));
        let messages = session["messages"].as_array().unwrap();
        // The main chain (1 -> 2 -> 3) keeps the user turn and the branch
        // assistant reply; the system node is filtered and the abandoned
        // sibling branch never appears.
        let texts: Vec<&str> = messages.iter().filter_map(|m| m["text"].as_str()).collect();
        assert!(texts.contains(&"hello devin"));
        assert!(texts.contains(&"working on it"));
        assert!(!texts.contains(&"noise"));
        assert!(!texts.contains(&"abandoned branch"));
        assert!(session["createdAt"].as_str().unwrap().contains("2026"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn exact_session_lookup_hydrates_only_requested_session() {
        let dir = std::env::temp_dir().join(format!("licoup-devin-hist-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db = build_db(&dir);
        let connection = rusqlite::Connection::open(&db).unwrap();
        for id in ["wanted", "other"] {
            connection
                .execute(
                    "INSERT INTO sessions(id, working_directory, model, created_at, last_activity_at, title, main_chain_id, hidden) VALUES(?1, '/w', 'm', 1, 100, 't', NULL, 0)",
                    [id],
                )
                .unwrap();
            insert_node(
                &connection,
                id,
                1,
                None,
                json!({"role": "user", "content": format!("message of {id}")}),
            );
        }
        drop(connection);
        let metadata = fs::metadata(&db).unwrap();
        let sessions = parse_devin_sessions_db(
            &db,
            "devin-cli-sessions",
            &metadata,
            &scan_config(json!({"sessionId": "wanted"})),
        );
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0]["nativeSessionId"], json!("wanted"));
        fs::remove_dir_all(&dir).unwrap();
        let _ = param_bool;
    }

    #[test]
    fn browse_defaults_to_ten_recent_sessions_descending() {
        let dir = std::env::temp_dir().join(format!("licoup-devin-hist-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db = build_db(&dir);
        let connection = rusqlite::Connection::open(&db).unwrap();
        for index in 0..30 {
            connection
                .execute(
                    "INSERT INTO sessions(id, working_directory, model, created_at, last_activity_at, title, main_chain_id, hidden) VALUES(?1, '/w', 'm', 1, ?2, ?3, 1, 0)",
                    rusqlite::params![format!("s{index}"), 1000 + index, format!("T{index}")],
                )
                .unwrap();
            insert_node(
                &connection,
                &format!("s{index}"),
                1,
                None,
                json!({"role": "user", "content": format!("hello {index}")}),
            );
        }
        let metadata = fs::metadata(&db).unwrap();
        let sessions = parse_devin_sessions_db(
            &db,
            "devin-cli-sessions",
            &metadata,
            &scan_config(json!({})),
        );
        assert_eq!(sessions.len(), 10, "browse caps at ten recent sessions");
        let first = sessions[0]["nativeSessionId"].as_str().unwrap();
        assert_eq!(first, "s29", "newest first");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn scoped_browse_hydration_keeps_lightweight_preview() {
        let dir = std::env::temp_dir().join(format!("licoup-devin-hist-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let db = build_db(&dir);
        let connection = rusqlite::Connection::open(&db).unwrap();
        connection
            .execute(
                "INSERT INTO sessions(id, working_directory, model, created_at, last_activity_at, title, main_chain_id, hidden) VALUES('s1', '/w', 'm', 1, 1000, 'T', 30, 0)",
                [],
            )
            .unwrap();
        for node in 1..=30 {
            insert_node(
                &connection,
                "s1",
                node,
                if node == 1 { None } else { Some(node - 1) },
                json!({"role": "user", "content": format!("m{node}")}),
            );
        }
        let metadata = fs::metadata(&db).unwrap();
        let scoped = parse_devin_sessions_db(
            &db,
            "devin-cli-sessions",
            &metadata,
            &scan_config(json!({"hydrateSessionIds": ["s1"]})),
        );
        assert_eq!(scoped.len(), 1);
        let count = scoped[0]["messages"].as_array().unwrap().len();
        assert!(count <= 6, "browse preview stays lightweight, got {count}");
        let exact = parse_devin_sessions_db(
            &db,
            "devin-cli-sessions",
            &metadata,
            &scan_config(json!({"sessionIds": ["s1"]})),
        );
        assert_eq!(exact.len(), 1);
        let exact_count = exact[0]["messages"].as_array().unwrap().len();
        assert_eq!(exact_count, 30, "exact open hydrates the full chain tail");
        fs::remove_dir_all(dir).unwrap();
    }
}
