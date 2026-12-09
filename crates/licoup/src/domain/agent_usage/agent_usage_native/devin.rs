//! Devin CLI token usage from `~/.local/share/devin/cli/sessions.db`.
//!
//! The session store routinely reaches tens of gigabytes, so it is never
//! hashed or re-read: a small sidecar SQLite database next to the native
//! usage cache keeps a `row_id` watermark plus per-day/model rollups. Every
//! scan only streams `message_nodes` rows beyond the watermark — steady-state
//! scans are milliseconds.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use agent_statistics::contract::HistoryUsageSummary;
use agent_statistics::persistence::client_state_store;
use agent_statistics::window::UsageWindow;
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde_json::{Value, json};

const SOURCE: &str = "devin-sessions-sqlite";
const UNAVAILABLE_SOURCE: &str = "native-usage-source-unavailable";
const SIDECAR_FILE_NAME: &str = "devin-usage-cache.sqlite3";
const SYNC_BATCH_ROWS: usize = 2_000;

type MetricRow = (
    i64,
    Option<i64>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
);

pub(super) fn summarize(
    scan_params: &Value,
    window: &UsageWindow,
    warnings: &mut Vec<Value>,
) -> Result<HistoryUsageSummary> {
    let Some(store) = devin_sessions_store(scan_params) else {
        // Devin without a local store is cleanly unavailable: the panel hides
        // the row instead of inventing numbers.
        return Ok(unavailable_summary());
    };
    let state_store = client_state_store(scan_params)?;
    let sidecar_path = state_store.root().join(SIDECAR_FILE_NAME);
    if let Err(error) = sync_sidecar(&store, &sidecar_path, window) {
        warnings.push(json!({
            "code": "devin_usage_sync_failed",
            "agentId": "devin",
        }));
        return Err(error);
    }
    aggregate(&sidecar_path, window)
}

fn unavailable_summary() -> HistoryUsageSummary {
    HistoryUsageSummary {
        source: Some(UNAVAILABLE_SOURCE),
        ..HistoryUsageSummary::default()
    }
}

fn devin_sessions_store(scan_params: &Value) -> Option<PathBuf> {
    let home = scan_params
        .get("homeDir")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(crate::domain::conversation::paths::home_dir);
    let path = home
        .join(".local")
        .join("share")
        .join("devin")
        .join("cli")
        .join("sessions.db");
    path.is_file().then_some(path)
}

fn open_read_only(path: &Path) -> Result<Connection> {
    let connection = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .context("devin sessions.db open failed")?;
    connection
        .busy_timeout(Duration::from_millis(1000))
        .context("devin sessions.db busy timeout failed")?;
    Ok(connection)
}

fn open_sidecar(path: &Path) -> Result<Connection> {
    let connection = Connection::open(path).context("devin usage sidecar open failed")?;
    connection.busy_timeout(Duration::from_millis(1000))?;
    connection.execute_batch(
        "CREATE TABLE IF NOT EXISTS devin_usage_watermark(last_row_id INTEGER NOT NULL);
         CREATE TABLE IF NOT EXISTS devin_usage_daily(
             day TEXT NOT NULL,
             model TEXT NOT NULL,
             input_tokens INTEGER NOT NULL,
             cached_input_tokens INTEGER NOT NULL,
             output_tokens INTEGER NOT NULL,
             message_count INTEGER NOT NULL,
             PRIMARY KEY(day, model)
         );",
    )?;
    Ok(connection)
}

fn watermark(sidecar: &Connection) -> Result<i64> {
    Ok(sidecar
        .query_row(
            "SELECT last_row_id FROM devin_usage_watermark LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap_or(0))
}

/// Streams unseen metric rows into the daily rollups. Rows without metrics
/// still advance the watermark so they are never re-read. Every read stays on
/// an index: cold starts only touch rows of recently active sessions through
/// `idx_sessions_activity` + `idx_message_nodes_session`, incremental runs
/// only walk rowids beyond the watermark.
fn sync_sidecar(store: &Path, sidecar_path: &Path, window: &UsageWindow) -> Result<()> {
    let source = open_read_only(store)?;
    let mut sidecar = open_sidecar(sidecar_path)?;
    let cursor = watermark(&sidecar)?;
    if cursor == 0 {
        cold_start_sync(&source, &mut sidecar, window)
    } else {
        incremental_sync(&source, &mut sidecar, window, cursor)
    }
}

/// Covers the largest usage window (90 days) plus slack so every rollup the
/// panel can render comes from indexed per-session reads instead of a scan of
/// the whole multi-gigabyte store.
const COLD_START_WINDOW_SECONDS: i64 = 95 * 86_400;

fn cold_start_sync(
    source: &Connection,
    sidecar: &mut Connection,
    window: &UsageWindow,
) -> Result<()> {
    let max_row_id: i64 = source.query_row(
        "SELECT COALESCE(MAX(row_id), 0) FROM message_nodes",
        [],
        |row| row.get(0),
    )?;
    let cutoff = window.now.unix_timestamp() - COLD_START_WINDOW_SECONDS;
    let mut session_statement = source.prepare(
        "SELECT id FROM sessions WHERE last_activity_at >= ?1 ORDER BY last_activity_at DESC",
    )?;
    let session_ids: Vec<String> = session_statement
        .query_map([cutoff], |row| row.get(0))?
        .flatten()
        .collect();
    let mut rows: Vec<MetricRow> = Vec::new();
    {
        let mut node_statement = source.prepare(
            "SELECT row_id, created_at,
                    json_extract(chat_message, '$.metadata.generation_model'),
                    json_extract(chat_message, '$.metadata.metrics.input_tokens'),
                    json_extract(chat_message, '$.metadata.metrics.output_tokens'),
                    json_extract(chat_message, '$.metadata.metrics.cache_read_tokens'),
                    json_extract(chat_message, '$.metadata.metrics.cache_creation_tokens')
             FROM message_nodes
             WHERE session_id = ?1
               AND json_extract(chat_message, '$.metadata.metrics.input_tokens') IS NOT NULL
             ORDER BY row_id ASC",
        )?;
        for session_id in &session_ids {
            let session_rows: Vec<MetricRow> = node_statement
                .query_map([session_id], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                        row.get(6)?,
                    ))
                })?
                .flatten()
                .collect();
            rows.extend(session_rows);
        }
    }
    let transaction = sidecar.transaction()?;
    upsert_rows(&transaction, &rows, window)?;
    save_watermark(&transaction, max_row_id)?;
    transaction.commit()?;
    Ok(())
}

fn incremental_sync(
    source: &Connection,
    sidecar: &mut Connection,
    window: &UsageWindow,
    cursor: i64,
) -> Result<()> {
    let mut cursor = cursor;
    loop {
        let mut statement = source.prepare(
            "SELECT row_id, created_at,
                    json_extract(chat_message, '$.metadata.generation_model'),
                    json_extract(chat_message, '$.metadata.metrics.input_tokens'),
                    json_extract(chat_message, '$.metadata.metrics.output_tokens'),
                    json_extract(chat_message, '$.metadata.metrics.cache_read_tokens'),
                    json_extract(chat_message, '$.metadata.metrics.cache_creation_tokens')
             FROM message_nodes
             WHERE row_id > ?1
             ORDER BY row_id ASC
             LIMIT ?2",
        )?;
        let rows: Vec<MetricRow> = statement
            .query_map(rusqlite::params![cursor, SYNC_BATCH_ROWS as i64], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })?
            .flatten()
            .collect();
        if rows.is_empty() {
            break;
        }
        let batch_max = rows.iter().map(|row| row.0).max().unwrap_or(cursor);
        let transaction = sidecar.transaction()?;
        upsert_rows(&transaction, &rows, window)?;
        save_watermark(&transaction, batch_max)?;
        transaction.commit()?;
        cursor = batch_max;
        if rows.len() < SYNC_BATCH_ROWS {
            break;
        }
    }
    Ok(())
}

fn upsert_rows(
    transaction: &rusqlite::Transaction<'_>,
    rows: &[MetricRow],
    window: &UsageWindow,
) -> Result<()> {
    for (row_id, created_at, model, input, output, cache_read, cache_creation) in rows {
        let _ = row_id;
        let input = input.unwrap_or(0);
        let output = output.unwrap_or(0);
        let cached = cache_read.unwrap_or(0) + cache_creation.unwrap_or(0);
        if input == 0 && output == 0 && cached == 0 {
            continue;
        }
        let Some(created_at) = created_at else {
            continue;
        };
        let day = day_key(*created_at, window.timezone_offset_minutes);
        if day.is_empty() {
            continue;
        }
        let model = model
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or(agent_statistics::contract::UNATTRIBUTED_MODEL)
            .to_owned();
        transaction.execute(
            "INSERT INTO devin_usage_daily(day, model, input_tokens, cached_input_tokens, output_tokens, message_count)
             VALUES(?1, ?2, ?3, ?4, ?5, 1)
             ON CONFLICT(day, model) DO UPDATE SET
                 input_tokens = input_tokens + excluded.input_tokens,
                 cached_input_tokens = cached_input_tokens + excluded.cached_input_tokens,
                 output_tokens = output_tokens + excluded.output_tokens,
                 message_count = message_count + 1",
            rusqlite::params![day, model, input, cached, output],
        )?;
    }
    Ok(())
}

fn save_watermark(transaction: &rusqlite::Transaction<'_>, max_row_id: i64) -> Result<()> {
    transaction.execute(
        "INSERT INTO devin_usage_watermark(last_row_id) VALUES(?1)
         ON CONFLICT(rowid) DO UPDATE SET last_row_id = excluded.last_row_id",
        rusqlite::params![max_row_id],
    )?;
    Ok(())
}

fn day_key(epoch_seconds: i64, timezone_offset_minutes: i64) -> String {
    // Devin records seconds; tolerate millisecond payloads defensively.
    let seconds = if epoch_seconds.abs() > 10_000_000_000 {
        epoch_seconds / 1000
    } else {
        epoch_seconds
    };
    let shifted = seconds + timezone_offset_minutes * 60;
    let Ok(time) = time::OffsetDateTime::from_unix_timestamp(shifted) else {
        return String::new();
    };
    format!(
        "{:04}-{:02}-{:02}",
        time.year(),
        time.month() as u8,
        time.day()
    )
}

fn aggregate(sidecar_path: &Path, window: &UsageWindow) -> Result<HistoryUsageSummary> {
    let sidecar = open_sidecar(sidecar_path)?;
    let mut statement = sidecar.prepare(
        "SELECT day, model, input_tokens, cached_input_tokens, output_tokens, message_count
         FROM devin_usage_daily
         WHERE day >= ?1 AND day <= ?2
         ORDER BY day ASC",
    )?;
    let rows: Vec<(String, String, i64, i64, i64, i64)> = statement
        .query_map(rusqlite::params![window.start, window.end], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })?
        .flatten()
        .collect();
    let mut summary = HistoryUsageSummary {
        source: Some(SOURCE),
        ..HistoryUsageSummary::default()
    };
    let mut models: BTreeMap<String, (u64, u64, u64)> = BTreeMap::new();
    for (day, model, input, cached, output, messages) in rows {
        let input = input.max(0) as u64;
        let cached = cached.max(0) as u64;
        let output = output.max(0) as u64;
        let total = input + cached + output;
        let entry = summary.daily_usage.entry(day).or_default();
        entry.prompt_tokens += input;
        entry.cached_input_tokens += cached;
        entry.completion_tokens += output;
        entry.total_tokens += total;
        entry.message_count += messages.max(0) as u64;
        entry.explicit_records += messages.max(0) as u64;
        summary.explicit_prompt_tokens += input;
        summary.explicit_cached_input_tokens += cached;
        summary.explicit_completion_tokens += output;
        summary.explicit_total_tokens += total;
        summary.explicit_records += messages.max(0) as u64;
        summary.message_count += messages.max(0) as u64;
        let model_entry = models.entry(model).or_default();
        model_entry.0 += input + cached;
        model_entry.1 += output;
        model_entry.2 += total;
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_store(dir: &Path) -> Connection {
        let store = dir.join("sessions.db");
        let connection = Connection::open(&store).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE sessions(id TEXT PRIMARY KEY, model TEXT, hidden INTEGER, last_activity_at INTEGER);
                 CREATE TABLE message_nodes(row_id INTEGER PRIMARY KEY, session_id TEXT, node_id INTEGER, parent_node_id INTEGER, chat_message TEXT, created_at INTEGER);",
            )
            .unwrap();
        connection
    }

    fn insert_metric_row(
        connection: &Connection,
        row_id: i64,
        created_at: i64,
        input: i64,
        output: i64,
        cache_read: i64,
    ) {
        let chat = json!({
            "role": "assistant",
            "metadata": {
                "generation_model": "swe-2-1-medium",
                "metrics": {
                    "input_tokens": input,
                    "output_tokens": output,
                    "cache_read_tokens": cache_read,
                    "cache_creation_tokens": null
                }
            }
        });
        connection
            .execute(
                "INSERT INTO message_nodes(row_id, session_id, node_id, chat_message, created_at) VALUES(?1, 's1', ?1, ?2, ?3)",
                rusqlite::params![row_id, chat.to_string(), created_at],
            )
            .unwrap();
    }

    #[test]
    fn incremental_sync_counts_new_rows_without_double_counting() {
        let dir = std::env::temp_dir().join(format!("licoup-devin-usage-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = dir.join("sessions.db");
        let sidecar = dir.join("sidecar.sqlite3");
        let connection = build_store(&dir);
        connection
            .execute(
                "INSERT INTO sessions(id, model, hidden, last_activity_at) VALUES('s1', 'swe-2-1-medium', 0, 1736510400)",
                [],
            )
            .unwrap();
        // 2025-01-10T12:00:00Z
        insert_metric_row(&connection, 1, 1_736_510_400, 100, 50, 25);
        insert_metric_row(&connection, 2, 1_736_510_400, 200, 60, 0);
        drop(connection);

        let window = UsageWindow {
            start: "2025-01-01".to_owned(),
            end: "2025-01-31".to_owned(),
            days: 30,
            timezone_offset_minutes: 0,
            timezone_transitions: Vec::new(),
            now: time::OffsetDateTime::from_unix_timestamp(1_736_510_400).unwrap(),
        };
        sync_sidecar(&store, &sidecar, &window).unwrap();
        let first = aggregate(&sidecar, &window).unwrap();
        assert_eq!(first.explicit_total_tokens, 100 + 50 + 25 + 200 + 60);
        assert_eq!(first.message_count, 2);

        // A second scan without new rows changes nothing.
        sync_sidecar(&store, &sidecar, &window).unwrap();
        let second = aggregate(&sidecar, &window).unwrap();
        assert_eq!(second.explicit_total_tokens, first.explicit_total_tokens);

        // Appending one row only counts the increment once.
        let connection = Connection::open(&store).unwrap();
        insert_metric_row(&connection, 3, 1_736_510_400, 10, 5, 0);
        drop(connection);
        sync_sidecar(&store, &sidecar, &window).unwrap();
        let third = aggregate(&sidecar, &window).unwrap();
        assert_eq!(
            third.explicit_total_tokens,
            first.explicit_total_tokens + 15
        );
        assert_eq!(third.message_count, 3);
        assert!(third.daily_usage.contains_key("2025-01-10"));

        std::fs::remove_dir_all(dir).unwrap();
    }
}
