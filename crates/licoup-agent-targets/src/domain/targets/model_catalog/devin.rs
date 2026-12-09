use super::*;
use licoup_foundation::platform::process_supervisor::run_bounded_untrusted_agent_output;
use std::time::Duration;

const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
// Product policy: every model-catalog scan waits up to one minute.
const DEVIN_CLI_MODEL_LOOKUP_TIMEOUT: Duration = Duration::from_secs(60);
pub(super) const DEVIN_CLI_SOURCE: &str = "devin-cli:models";

pub(super) fn collect_devin_cli_model_catalog(
    params: &Value,
    entries: &mut BTreeMap<String, ModelCatalogEntry>,
    fusion: &mut BTreeMap<String, ModelCatalogEntry>,
    diagnostics: &mut Vec<Value>,
) -> bool {
    if !agent_cli_model_lookup_enabled(params) {
        diagnostics.push(json!({"source": DEVIN_CLI_SOURCE, "status": "disabled"}));
        return false;
    }
    let program = param_string(params, "devinCliPath")
        .map(PathBuf::from)
        .or_else(|| find_binary(&["devin"]));
    let Some(program) = program else {
        return false;
    };
    if !crate::domain::targets::scan_paths::discovered_agent_may_execute(&program, true) {
        diagnostics.push(json!({"source": DEVIN_CLI_SOURCE, "status": "execution-denied"}));
        return false;
    }
    let mut command = Command::new(program);
    command.arg("models");
    crate::platform::user_shell_environment::apply_to_command(&mut command);
    let Ok(output) = run_bounded_untrusted_agent_output(
        &mut command,
        DEVIN_CLI_MODEL_LOOKUP_TIMEOUT,
        MAX_OUTPUT_BYTES,
    ) else {
        diagnostics.push(json!({"source": DEVIN_CLI_SOURCE, "status": "command-failed"}));
        return false;
    };
    if output.timed_out || output.truncated || !output.status.is_some_and(|status| status.success())
    {
        diagnostics.push(json!({"source": DEVIN_CLI_SOURCE, "status": "unavailable"}));
        return false;
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    if collect_devin_models_from_output(&raw, entries, fusion) == 0 {
        diagnostics.push(json!({"source": DEVIN_CLI_SOURCE, "status": "empty"}));
        return false;
    }
    true
}

/// Parses `devin models`: unindented family headers and `aliases:` rows are
/// skipped; each model row is two leading spaces, the model id, a wide gap,
/// the display name and an optional `[context/pricing]` tail.
fn collect_devin_models_from_output(
    raw: &str,
    entries: &mut BTreeMap<String, ModelCatalogEntry>,
    fusion: &mut BTreeMap<String, ModelCatalogEntry>,
) -> usize {
    let before = entries.len();
    for line in raw.lines() {
        if !line.starts_with("  ") || line.starts_with("   ") {
            continue;
        }
        let row = line.trim();
        if row.is_empty() || row.starts_with("aliases:") {
            continue;
        }
        let mut split = row.splitn(2, char::is_whitespace);
        let Some(id) = split.next() else { continue };
        let rest = split.next().unwrap_or("").trim();
        if rest.is_empty() || id.contains('(') {
            continue;
        }
        // The display name ends where the bracketed metadata tail begins.
        let display = rest
            .split('[')
            .next()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        // Fusion rows are Cartesian lead x sidekick combinations; they never
        // enter the flat picker. The lead keeps its own effort/variant suffix
        // and carries its compatible sidekicks as structured metadata.
        if let Some(fusion_body) = id.strip_prefix("fusion-") {
            if let Some((lead, sidekick)) = fusion_body.split_once("-sidekick-") {
                let sidekick = sidekick.to_string();
                let entry = fusion
                    .entry(lead.to_string())
                    .or_insert_with(|| ModelCatalogEntry {
                        name: lead.to_string(),
                        display_name: canonical_model_display_name(lead),
                        provider: Some("devin".to_string()),
                        provider_id: None,
                        provider_inferred: false,
                        ephemeral: false,
                        sources: BTreeSet::from([DEVIN_CLI_SOURCE.to_string()]),
                        reasoning_efforts: Vec::new(),
                    });
                entry.extend_reasoning_efforts([sidekick]);
            }
            continue;
        }
        // Effort suffixes collapse into the base model's reasoning efforts so
        // the picker lists one row per model; speed variants (`fast`,
        // `lightning`) stay distinct rows because they differ in pricing.
        let (base, effort) = split_devin_model_effort(id);
        let display = if effort.is_some() {
            display.map(strip_devin_display_variant_tail)
        } else {
            display
        };
        if let Some(effort) = effort {
            if let Some(entry) = add_model_catalog_entry_with_provider(
                entries,
                &base,
                display,
                Some("devin"),
                None,
                DEVIN_CLI_SOURCE,
                BTreeSet::new(),
            ) {
                entry.extend_reasoning_efforts([effort]);
            }
        } else {
            add_model_catalog_entry_with_provider(
                entries,
                &base,
                display,
                Some("devin"),
                None,
                DEVIN_CLI_SOURCE,
                BTreeSet::new(),
            );
        }
    }
    entries.len().saturating_sub(before)
}

/// Splits Devin's effort token out of a model id wherever it appears as a
/// dash-delimited segment at the end or directly before a speed variant:
/// `swe-2-1-low-fast` -> (`swe-2-1-fast`, low), `swe-2-1-xhigh` ->
/// (`swe-2-1`, xhigh). Ids without an effort segment stand unchanged.
fn split_devin_model_effort(id: &str) -> (String, Option<String>) {
    const EFFORTS: [&str; 5] = ["xhigh", "high", "medium", "low", "max"];
    for effort in EFFORTS {
        let needle = format!("-{effort}");
        if let Some(position) = id.find(&needle) {
            let after = &id[position + needle.len()..];
            if after.is_empty() || after == "-fast" || after == "-lightning" {
                let base = format!("{}{}", &id[..position], after);
                if !base.is_empty() {
                    return (base, Some(effort.to_string()));
                }
            }
        }
    }
    (id.to_string(), None)
}

/// Drops the trailing effort word (and speed word) from a display name such as
/// `SWE-2.1 Ultrafast High` or `Claude Opus 5.5 Medium`, preserving the family
/// display (`SWE-2.1 Ultrafast`, `Claude Opus 5.5`).
fn strip_devin_display_variant_tail(display: &str) -> &str {
    const TAILS: [&str; 10] = [
        " XHigh", " High", " Medium", " Low", " Max", " xhigh", " high", " medium", " low", " max",
    ];
    let mut tail = display;
    for suffix in TAILS {
        if let Some(stripped) = tail.strip_suffix(suffix) {
            tail = stripped.trim_end();
            break;
        }
    }
    tail
}

/// The user's explicit model selection in `~/.config/devin/config.json`. Only
/// non-secret selection keys are read; the file frequently carries no model
/// key at all, in which case the CLI catalog stands on its own.
pub(super) fn devin_configured_default_model(params: &Value) -> Option<String> {
    let home = home_dir_for_model_catalog(params)?;
    let path = home.join(".config").join("devin").join("config.json");
    if !crate::domain::targets::scan_paths::probe_exists_under_home(&path, &home) {
        return None;
    }
    let document = fs::read_to_string(path).ok()?;
    let value = serde_json::from_str::<Value>(&document).ok()?;
    for key in ["model", "defaultModel", "default_model"] {
        if let Some(name) = value
            .get(key)
            .and_then(Value::as_str)
            .and_then(sanitize_model_name)
        {
            return Some(name);
        }
    }
    None
}

/// Most recent non-empty model recorded in the Devin CLI session store
/// (`~/.local/share/devin/cli/sessions.db`). The database can reach tens of
/// gigabytes, so the lookup is one indexed read: `idx_sessions_activity`
/// serves the `ORDER BY last_activity_at DESC LIMIT 1` ordering and the file
/// is opened strictly read-only. Nothing is invented when the store is
/// absent.
pub(super) fn devin_sessions_default_model(params: &Value) -> Option<String> {
    let home = home_dir_for_model_catalog(params)?;
    let path = home
        .join(".local")
        .join("share")
        .join("devin")
        .join("cli")
        .join("sessions.db");
    if !crate::domain::targets::scan_paths::probe_exists_under_home(&path, &home) {
        return None;
    }
    let connection = rusqlite::Connection::open_with_flags(
        path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    let _ = connection.busy_timeout(Duration::from_millis(1000));
    let model = connection
        .query_row(
            "SELECT model FROM sessions WHERE hidden = 0 AND model != '' \
             ORDER BY last_activity_at DESC LIMIT 1",
            [],
            |row| row.get::<_, String>(0),
        )
        .ok()?;
    sanitize_model_name(&model)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_devin_models_output() {
        let raw = "Available models (2 families)\n\
                   \n\
                   SWE-2.1 (swe-2.1)\n\
                   \x20 swe-2-1-medium                                                             SWE-2.1 Medium  [262K context, Free]\n\
                   \x20 swe-2-1                                                                    SWE-2.1  [262K context, Free]\n\
                   \n\
                   SWE-2 (swe-2)\n\
                   \x20 aliases: swe\n\
                   \x20 swe-2-high                                                                 SWE-2 High  [262K context, Free]\n";
        let mut entries = BTreeMap::new();
        let mut fusion = BTreeMap::new();
        let count = collect_devin_models_from_output(raw, &mut entries, &mut fusion);
        assert_eq!(count, 2);
        let names = entries
            .values()
            .map(|entry| entry.name.as_str())
            .collect::<Vec<_>>();
        assert!(names.contains(&"swe-2-1"));
        assert!(names.contains(&"swe-2"));
        assert!(!names.contains(&"swe-2-1-medium"));
        assert!(!names.contains(&"swe-2-high"));
        assert!(!names.contains(&"swe"));
        let swe_2_1 = entries
            .values()
            .find(|entry| entry.name == "swe-2-1")
            .unwrap();
        assert_eq!(swe_2_1.reasoning_efforts, vec!["medium".to_string()]);
        assert_eq!(
            swe_2_1.display_name,
            canonical_model_display_name("SWE-2.1")
        );
        assert!(
            entries
                .values()
                .all(|entry| entry.sources.contains(DEVIN_CLI_SOURCE))
        );
    }

    #[test]
    fn fusion_combinations_collapse_into_structured_sidekick_metadata() {
        let raw = "Available models (2 families)\n\
                   \n\
                   Claude Opus 5.5 (claude-opus-5.5)\n\
                   \x20 claude-opus-5-5-medium                                                     Claude Opus 5.5 Medium  [1M context]\n\
                   \x20 claude-opus-5-5-high                                                       Claude Opus 5.5 High  [1M context]\n\
                   \n\
                   Fusion (fusion)\n\
                   \x20 fusion-claude-opus-5-5-medium-sidekick-swe-2-medium                        Fusion (Claude Opus 5.5 Medium + SWE-2 Medium)  [1M context]\n\
                   \x20 fusion-claude-opus-5-5-high-sidekick-swe-2-1-medium                        Fusion (Claude Opus 5.5 High + SWE-2.1 Medium)  [1M context]\n\
                   \x20 fusion-claude-opus-5-5-medium-sidekick-swe-2-1-medium                      Fusion (Claude Opus 5.5 Medium + SWE-2.1 Medium)  [1M context]\n";
        let mut entries = BTreeMap::new();
        let mut fusion = BTreeMap::new();
        let count = collect_devin_models_from_output(raw, &mut entries, &mut fusion);
        assert_eq!(count, 1);
        assert!(
            entries
                .values()
                .all(|entry| !entry.name.starts_with("fusion-"))
        );
        let lead = fusion.get("claude-opus-5-5-medium").unwrap();
        assert_eq!(
            lead.reasoning_efforts,
            vec!["swe-2-medium".to_string(), "swe-2-1-medium".to_string()]
        );
        assert!(fusion.contains_key("claude-opus-5-5-high"));
    }

    #[test]
    fn reads_configured_default_model_without_secret_keys() {
        let dir = std::env::temp_dir().join(format!("licoup-devin-home-{}", uuid::Uuid::new_v4()));
        let config_dir = dir.join(".config").join("devin");
        fs::create_dir_all(&config_dir).unwrap();
        fs::write(
            config_dir.join("config.json"),
            json!({"version": 1, "model": "swe-2-1-medium", "api_key": "redacted"}).to_string(),
        )
        .unwrap();
        let default =
            devin_configured_default_model(&json!({"homeDir": dir.display().to_string()}));
        assert_eq!(default.as_deref(), Some("swe-2-1-medium"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reads_latest_model_from_sessions_db_when_config_silent() {
        let dir = std::env::temp_dir().join(format!("licoup-devin-home-{}", uuid::Uuid::new_v4()));
        let cli_dir = dir.join(".local").join("share").join("devin").join("cli");
        fs::create_dir_all(&cli_dir).unwrap();
        let connection = rusqlite::Connection::open(cli_dir.join("sessions.db")).unwrap();
        connection
            .execute_batch(
                "CREATE TABLE sessions(id TEXT PRIMARY KEY, model TEXT, hidden INTEGER, last_activity_at INTEGER);",
            )
            .unwrap();
        connection
            .execute("INSERT INTO sessions VALUES('a', 'swe-2', 0, 100)", [])
            .unwrap();
        connection
            .execute(
                "INSERT INTO sessions VALUES('b', 'swe-2-1-medium', 0, 200)",
                [],
            )
            .unwrap();
        connection
            .execute(
                "INSERT INTO sessions VALUES('c', 'hidden-model', 1, 300)",
                [],
            )
            .unwrap();
        drop(connection);
        let default = devin_sessions_default_model(&json!({"homeDir": dir.display().to_string()}));
        assert_eq!(default.as_deref(), Some("swe-2-1-medium"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_sessions_db_yields_no_invented_default() {
        let dir = std::env::temp_dir().join(format!("licoup-devin-home-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let default = devin_sessions_default_model(&json!({"homeDir": dir.display().to_string()}));
        assert_eq!(default, None);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn missing_config_yields_no_invented_default() {
        let dir = std::env::temp_dir().join(format!("licoup-devin-home-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();
        let default =
            devin_configured_default_model(&json!({"homeDir": dir.display().to_string()}));
        assert_eq!(default, None);
        fs::remove_dir_all(dir).unwrap();
    }
}
