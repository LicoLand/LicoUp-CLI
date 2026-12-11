use super::super::antigravity::collect_model_catalog_from_cli_lines;
use super::*;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[test]
fn model_catalog_preserves_antigravity_available_model_names() {
    let catalog = model_catalog_for_target(
        &fixture(),
        "antigravity",
        None,
        &json!({
            "includeHistoryModelCatalog": false,
            "antigravityAvailableModelsJson": json!({
                "models": {
                    "gemini-flash-medium": {
                        "displayName": "Gemini 3.5 Flash (Medium)",
                        "reasoningEfforts": ["low", "medium", "high"]
                    },
                    "claude-opus-thinking": {
                        "displayName": "Claude Opus 4.6 (Thinking)",
                        "reasoningEfforts": ["high"]
                    }
                }
            }).to_string()
        }),
    );

    let names = catalog["models"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(names.contains(&"Gemini 3.5 Flash (Medium)"));
    assert!(names.contains(&"Claude Opus 4.6 (Thinking)"));
    assert!(
        catalog["models"]
            .as_array()
            .unwrap()
            .iter()
            .all(|model| model["reasoningEfforts"].as_array().unwrap().is_empty())
    );
}

#[test]
fn model_catalog_reads_antigravity_cli_model_lines() {
    let mut entries = BTreeMap::<String, ModelCatalogEntry>::new();
    let added = collect_model_catalog_from_cli_lines(
        r#"
Model ID          Name
Gemini 3.5 Flash (Medium)
Gemini 3.5 Flash (High)
Claude Opus 4.6 (Thinking)
"#,
        "antigravity-cli:models",
        &mut entries,
    );

    assert_eq!(added, 3);
    assert!(
        entries
            .values()
            .any(|entry| { entry.name == "Gemini 3.5 Flash (Medium)" && entry.provider.is_none() })
    );
    assert!(entries.values().all(|entry| !entry.provider_inferred));
}

#[test]
fn antigravity_cli_model_lines_split_id_from_display_name() {
    let mut entries = BTreeMap::<String, ModelCatalogEntry>::new();
    let added = collect_model_catalog_from_cli_lines(
        "gemini-3.7-flash-high Gemini 3.7 Flash (High)\ngemini-3.7-flash-low  Gemini 3.7 Flash (Low)\n",
        "antigravity-cli:models",
        &mut entries,
    );

    assert_eq!(added, 2);
    let high = entries
        .values()
        .find(|entry| entry.name == "gemini-3.7-flash-high")
        .expect("id-only selector entry");
    assert_eq!(high.display_name, "Gemini 3.7 Flash (High)");
    assert!(
        entries
            .values()
            .any(|entry| entry.name == "gemini-3.7-flash-low"
                && entry.display_name == "Gemini 3.7 Flash (Low)")
    );
    // A capitalized line stays a bare display name with no id column.
    let mut named = BTreeMap::<String, ModelCatalogEntry>::new();
    collect_model_catalog_from_cli_lines(
        "Gemini 3.5 Flash (Medium)\n",
        "antigravity-cli:models",
        &mut named,
    );
    assert!(
        named
            .values()
            .any(|entry| entry.name == "Gemini 3.5 Flash (Medium)")
    );
}

#[cfg(unix)]
#[test]
fn antigravity_cli_model_lookup_preserves_real_results() {
    let dir = temp_test_dir("antigravity-cli-models");
    let config_path = dir.join("settings.json");
    fs::write(&config_path, r#"{"model":"gemini-3.1-pro-preview"}"#).unwrap();
    let executable = dir.join("agent-models");
    fs::write(
        &executable,
        r#"#!/bin/sh
printf 'gemini-3.6-flash-medium\nclaude-opus-4-6-thinking\ngpt-oss-120b-medium\n'
"#,
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

    let catalog = model_catalog_for_target(
        &fixture(),
        "antigravity",
        Some(&config_path),
        &json!({
            "includeHistoryModelCatalog": false,
            "enableAgentCliModelLookup": true,
            "antigravityCliPath": display_path(executable),
        }),
    );

    assert!(
        catalog["models"]
            .as_array()
            .unwrap()
            .iter()
            .any(|model| model["name"] == "gemini-3.6-flash-medium")
    );
    assert!(
        !catalog["models"]
            .as_array()
            .unwrap()
            .iter()
            .any(|model| model["name"] == "gemini-3.1-pro-preview")
    );
    assert!(
        catalog["sources"]
            .as_array()
            .unwrap()
            .contains(&json!("antigravity-cli"))
    );
}

#[cfg(unix)]
#[test]
fn antigravity_cli_model_lookup_uses_the_user_shell_environment() {
    let dir = temp_test_dir("antigravity-cli-shell-env");
    let executable = dir.join("agent-models");
    fs::write(
        &executable,
        r#"#!/bin/sh
if [ "$LICO_TEST_SHELL_SNAPSHOT_MARKER" != "shell-snapshot-env" ]; then
exit 1
fi
printf 'gemini-account-model\nclaude-account-model\n'
"#,
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    // The lookup child observes the user shell snapshot; pin it so the
    // marker channel is explicit instead of ambient process inheritance.
    let _pin = crate::platform::user_shell_environment::pin_process_env_snapshot_for_testing(&[(
        "LICO_TEST_SHELL_SNAPSHOT_MARKER",
        "shell-snapshot-env",
    )]);
    let catalog = super::super::model_catalog_for_target(
        &fixture(),
        "antigravity",
        None,
        &json!({
            "homeDir": display_path(dir),
            "includeHistoryModelCatalog": false,
            "enableAgentCliModelLookup": true,
            "antigravityCliPath": display_path(executable),
        }),
    );
    let names = catalog["models"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(names.contains(&"gemini-account-model"));
    assert!(names.contains(&"claude-account-model"));
}

#[cfg(unix)]
#[test]
fn antigravity_cli_model_lookup_times_out_without_blocking_catalog() {
    let dir = temp_test_dir("antigravity-cli-timeout");
    let executable = dir.join("agent-models");
    fs::write(&executable, "#!/bin/sh\nsleep 30\n").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
    let started = Instant::now();

    let catalog = model_catalog_for_target(
        &fixture(),
        "antigravity",
        None,
        &json!({
            "includeHistoryModelCatalog": false,
            "enableAgentCliModelLookup": true,
            "antigravityCliPath": display_path(executable),
            "antigravityCliModelLookupTimeoutMs": 100,
        }),
    );

    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(catalog["diagnostics"].as_array().unwrap().iter().any(
        |diagnostic| diagnostic["source"] == "antigravity-cli:models"
            && diagnostic["status"] == "timeout"
    ));
}

#[cfg(unix)]
#[test]
fn antigravity_cli_timeout_keeps_configured_settings_models_only() {
    // Mirrors the Adaptive Flywheel failure mode: when `agy models` does
    // not finish in time, only the models named in local settings remain.
    let dir = temp_test_dir("antigravity-cli-timeout-settings");
    let home = dir.join("home");
    let gemini = home.join(".gemini");
    fs::create_dir_all(gemini.join("antigravity-cli")).unwrap();
    fs::write(
        gemini.join("settings.json"),
        r#"{"model":{"name":"gemini-3.1-pro-preview"}}"#,
    )
    .unwrap();
    fs::write(
        gemini.join("antigravity-cli").join("settings.json"),
        r#"{"model":"Gemini 3.5 Flash (High)"}"#,
    )
    .unwrap();
    let executable = dir.join("agent-models");
    fs::write(&executable, "#!/bin/sh\nsleep 30\n").unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

    let catalog = model_catalog_for_target(
        &fixture(),
        "antigravity",
        None,
        &json!({
            "homeDir": display_path(home),
            "includeHistoryModelCatalog": false,
            "enableAgentCliModelLookup": true,
            "antigravityCliPath": display_path(executable),
            "antigravityCliModelLookupTimeoutMs": 100,
        }),
    );

    let names = catalog["models"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(names.len(), 2);
    assert!(names.contains(&"gemini-3.1-pro-preview"));
    assert!(names.contains(&"Gemini 3.5 Flash (High)"));
}

#[cfg(unix)]
#[test]
fn antigravity_local_catalog_unions_cli_instead_of_replacing() {
    let dir = temp_test_dir("antigravity-local-union");
    let home = dir.join("home");
    let available = home
        .join(".gemini")
        .join("antigravity")
        .join("available-models.json");
    fs::create_dir_all(available.parent().unwrap()).unwrap();
    fs::write(
        &available,
        json!({
            "models": {
                "gemini-3-pro": { "displayName": "Gemini 3 Pro" },
                "claude-sonnet-4-6": { "displayName": "Claude Sonnet 4.6" }
            }
        })
        .to_string(),
    )
    .unwrap();
    let executable = dir.join("agent-models");
    fs::write(
        &executable,
        r#"#!/bin/sh
printf 'gemini-3-flash\nclaude-sonnet-4-6\n'
"#,
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();

    let catalog = model_catalog_for_target(
        &fixture(),
        "antigravity",
        None,
        &json!({
            "homeDir": display_path(home),
            "includeHistoryModelCatalog": false,
            "enableAgentCliModelLookup": true,
            "antigravityCliPath": display_path(executable),
        }),
    );
    let names = catalog["models"]
        .as_array()
        .unwrap()
        .iter()
        .map(|model| model["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(
        names
            .iter()
            .any(|name| name.contains("Gemini 3 Pro") || *name == "gemini-3-pro")
    );
    assert!(names.contains(&"gemini-3-flash"));
    assert!(
        names
            .iter()
            .any(|name| name.contains("Claude Sonnet 4.6") || *name == "claude-sonnet-4-6")
    );
}
